use std::collections::{HashMap, HashSet};
use std::time::Duration;

use chrono::{DateTime, Utc};
use rand::Rng;
use rusqlite::{params, OptionalExtension, Row, Transaction};

use crate::database::dbcore::{format_db_time, parse_db_time, parse_db_time_opt, DbCore};
use crate::database::models::{
    ScheduledExec, ScheduledExecRun, Task, TaskResult, SCHEDULED_EXEC_RUN_DISPATCHED,
};
use crate::protocol::v2;

const TASK_WRITE_CHUNK_SIZE: usize = 400;
const SAVE_TASK_RESULT_ATTEMPTS: usize = 8;
const MAX_TASK_RESULT_BYTES: usize = 1 << 20;

pub const ERR_RECORD_NOT_FOUND: &str = "record not found";
pub const ERR_SCHEDULE_GONE: &str = "scheduled task not found";
pub const ERR_SCHEDULED_EXEC_ORDER: &str = "scheduled task order is invalid";

fn row_to_task(row: &Row<'_>) -> Result<Task, rusqlite::Error> {
    let raw_clients = row.get::<_, Option<String>>(1)?.unwrap_or_default();
    let clients: Vec<String> = serde_json::from_str(&raw_clients).unwrap_or_default();
    Ok(Task {
        task_id: row.get(0)?,
        clients,
        command: row.get::<_, Option<String>>(2)?.unwrap_or_default(),
    })
}

fn row_to_task_result(row: &Row<'_>) -> Result<TaskResult, rusqlite::Error> {
    let finished_raw: Option<String> = row.get(4)?;
    let created_raw: Option<String> = row.get(5)?;
    Ok(TaskResult {
        task_id: row.get::<_, Option<String>>(0)?.unwrap_or_default(),
        client: row.get::<_, Option<String>>(1)?.unwrap_or_default(),
        result: row.get::<_, Option<String>>(2)?.unwrap_or_default(),
        exit_code: row.get(3)?,
        finished_at: parse_db_time_opt(finished_raw),
        created_at: parse_db_time(created_raw),
    })
}

fn row_to_scheduled_exec(row: &Row<'_>) -> Result<ScheduledExec, rusqlite::Error> {
    let raw_clients = row.get::<_, Option<String>>(3)?.unwrap_or_default();
    let clients: Vec<String> = serde_json::from_str(&raw_clients).unwrap_or_default();
    let last_raw: Option<String> = row.get(13)?;
    let next_raw: Option<String> = row.get(14)?;
    let created_raw: Option<String> = row.get(16)?;
    let updated_raw: Option<String> = row.get(17)?;
    Ok(ScheduledExec {
        id: row.get(0)?,
        name: row.get(1)?,
        command: row.get(2)?,
        clients,
        owner_user_uuid: row.get::<_, Option<String>>(4)?.unwrap_or_default(),
        enabled: row.get::<_, i64>(5)? != 0,
        disabled_reason: row.get::<_, Option<String>>(6)?.unwrap_or_default(),
        kind: row.get(7)?,
        interval_minutes: row.get::<_, Option<i32>>(8)?.unwrap_or(0),
        time_of_day: row.get::<_, Option<String>>(9)?.unwrap_or_default(),
        weekday: row.get::<_, Option<i32>>(10)?.unwrap_or(0),
        weekdays: row.get::<_, Option<String>>(11)?.unwrap_or_default(),
        month_day: row.get::<_, Option<i32>>(12)?.unwrap_or(0),
        last_run_at: parse_db_time_opt(last_raw),
        next_run_at: parse_db_time_opt(next_raw),
        sort_order: row.get::<_, Option<i32>>(15)?.unwrap_or(0),
        created_at: parse_db_time(created_raw),
        updated_at: parse_db_time(updated_raw),
    })
}

fn row_to_scheduled_exec_run(row: &Row<'_>) -> Result<ScheduledExecRun, rusqlite::Error> {
    let started_raw: Option<String> = row.get(9)?;
    Ok(ScheduledExecRun {
        id: row.get(0)?,
        schedule_id: row.get(1)?,
        task_id: row.get::<_, Option<String>>(2)?.unwrap_or_default(),
        status: row.get(3)?,
        note: row.get::<_, Option<String>>(4)?.unwrap_or_default(),
        sent: row.get::<_, Option<i32>>(5)?.unwrap_or(0),
        queued: row.get::<_, Option<i32>>(6)?.unwrap_or(0),
        offline: row.get::<_, Option<i32>>(7)?.unwrap_or(0),
        failed: row.get::<_, Option<i32>>(8)?.unwrap_or(0),
        started_at: parse_db_time(started_raw),
    })
}

const SCHEDULED_EXEC_SELECT: &str =
    "SELECT id, name, command, clients, owner_user_uuid, enabled, disabled_reason, kind,
            interval_minutes, time_of_day, weekday, weekdays, month_day,
            last_run_at, next_run_at, sort_order, created_at, updated_at
     FROM scheduled_execs";

const SCHEDULED_EXEC_RUN_SELECT: &str =
    "SELECT id, schedule_id, task_id, status, note, sent, queued, offline, failed, started_at
     FROM scheduled_exec_runs";

// ---- Exec tasks & results ----

pub fn create_task(
    db: &DbCore,
    task_id: &str,
    clients: &[String],
    command: &str,
) -> Result<(), String> {
    let clients_json = serde_json::to_string(clients).unwrap_or_else(|_| "[]".to_string());
    let now_str = format_db_time(Utc::now());
    db.with_conn_mut(|conn| {
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO tasks (task_id, clients, command) VALUES (?1, ?2, ?3)",
            params![task_id, clients_json, command],
        )?;
        for chunk in clients.chunks(TASK_WRITE_CHUNK_SIZE) {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO task_results (task_id, client, result, exit_code, finished_at, created_at)
                 VALUES (?1, ?2, '', NULL, NULL, ?3)",
            )?;
            for client in chunk {
                stmt.execute(params![task_id, client, now_str])?;
            }
        }
        tx.commit()
    })
}

pub fn get_task_by_task_id(db: &DbCore, task_id: &str) -> Result<Option<Task>, String> {
    db.with_conn(|conn| {
        conn.query_row(
            "SELECT task_id, clients, command FROM tasks WHERE task_id = ?1",
            params![task_id],
            row_to_task,
        )
        .optional()
    })
}

pub fn get_tasks_by_client_id(db: &DbCore, client_id: &str) -> Result<Vec<Task>, String> {
    let like = format!("%{client_id}%");
    db.with_conn(|conn| {
        let mut st =
            conn.prepare("SELECT task_id, clients, command FROM tasks WHERE clients LIKE ?1")?;
        let rows = st.query_map(params![like], row_to_task)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    })
}

pub fn get_specific_task_result(
    db: &DbCore,
    task_id: &str,
    client_id: &str,
) -> Result<Option<TaskResult>, String> {
    db.with_conn(|conn| {
        conn.query_row(
            "SELECT task_id, client, result, exit_code, finished_at, created_at
             FROM task_results WHERE task_id = ?1 AND client = ?2 LIMIT 1",
            params![task_id, client_id],
            row_to_task_result,
        )
        .optional()
    })
}

pub fn get_all_tasks(db: &DbCore) -> Result<Vec<Task>, String> {
    db.with_conn(|conn| {
        let mut st = conn.prepare("SELECT task_id, clients, command FROM tasks")?;
        let rows = st.query_map([], row_to_task)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    })
}

pub fn get_task_results_by_task_id(db: &DbCore, task_id: &str) -> Result<Vec<TaskResult>, String> {
    db.with_conn(|conn| {
        let mut st = conn.prepare(
            "SELECT task_id, client, result, exit_code, finished_at, created_at
             FROM task_results WHERE task_id = ?1",
        )?;
        let rows = st.query_map(params![task_id], row_to_task_result)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    })
}

pub fn get_task_results_by_task_id_and_clients(
    db: &DbCore,
    task_id: &str,
    client_ids: &[String],
) -> Result<Vec<TaskResult>, String> {
    if client_ids.is_empty() {
        return get_task_results_by_task_id(db, task_id);
    }
    let placeholders = vec!["?"; client_ids.len()].join(", ");
    let sql = format!(
        "SELECT task_id, client, result, exit_code, finished_at, created_at
         FROM task_results WHERE task_id = ? AND client IN ({placeholders})"
    );
    let mut vals: Vec<rusqlite::types::Value> = Vec::with_capacity(client_ids.len() + 1);
    vals.push(rusqlite::types::Value::Text(task_id.to_string()));
    for id in client_ids {
        vals.push(rusqlite::types::Value::Text(id.clone()));
    }
    db.with_conn(|conn| {
        let mut st = conn.prepare(&sql)?;
        let rows = st.query_map(rusqlite::params_from_iter(vals.iter()), row_to_task_result)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    })
}

pub fn cancel_undelivered_task_result(
    db: &DbCore,
    task_id: &str,
    client_id: &str,
    result: &str,
) -> Result<(), String> {
    if task_id.is_empty() || client_id.is_empty() {
        return Ok(());
    }
    let now_str = format_db_time(Utc::now());
    let truncated = truncate_task_result(result);
    db.with_conn(|conn| {
        conn.execute(
            "UPDATE task_results SET result = ?1, exit_code = -1, finished_at = ?2
             WHERE task_id = ?3 AND client = ?4 AND finished_at IS NULL",
            params![truncated, now_str, task_id, client_id],
        )?;
        Ok(())
    })
}

pub fn is_weak_incoming_task_result(result: &str, status: &str) -> bool {
    if status == v2::TASK_RESULT_STATUS_INTERRUPTED {
        return true;
    }
    result == v2::INTERRUPTED_TASK_RESULT_TEXT || result == v2::DELIVERY_TIMEOUT_TASK_RESULT
}

pub fn truncate_task_result(result: &str) -> String {
    if result.len() <= MAX_TASK_RESULT_BYTES {
        return result.to_string();
    }
    let mut end = MAX_TASK_RESULT_BYTES;
    while end > 0 && !result.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n[truncated]", &result[..end])
}

fn retry_sleep(attempt: usize) {
    let base_ms = (25u64 << (attempt - 1)).min(500);
    let jitter = if base_ms / 2 > 0 {
        rand::thread_rng().gen_range(0..(base_ms / 2))
    } else {
        0
    };
    std::thread::sleep(Duration::from_millis(base_ms + jitter));
}

pub fn save_incoming_task_result(
    db: &DbCore,
    task_id: &str,
    client_id: &str,
    result: &str,
    status: &str,
    exit_code: i32,
    timestamp: DateTime<Utc>,
) -> Result<(), String> {
    let truncated = truncate_task_result(result);
    let ts_str = format_db_time(timestamp);
    let weak = is_weak_incoming_task_result(result, status);
    let mut last_err = String::new();
    for attempt in 1..=SAVE_TASK_RESULT_ATTEMPTS {
        let res = db.with_conn(|conn| {
            let affected = if weak {
                conn.execute(
                    "UPDATE task_results SET result = ?1, exit_code = ?2, finished_at = ?3
                     WHERE task_id = ?4 AND client = ?5
                       AND (finished_at IS NULL OR result = '' OR result = ?6)",
                    params![
                        truncated,
                        exit_code,
                        ts_str,
                        task_id,
                        client_id,
                        v2::INTERRUPTED_TASK_RESULT_TEXT
                    ],
                )?
            } else {
                conn.execute(
                    "UPDATE task_results SET result = ?1, exit_code = ?2, finished_at = ?3
                     WHERE task_id = ?4 AND client = ?5",
                    params![truncated, exit_code, ts_str, task_id, client_id],
                )?
            };
            if affected > 0 {
                return Ok(Some(()));
            }
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM task_results WHERE task_id = ?1 AND client = ?2",
                params![task_id, client_id],
                |r| r.get(0),
            )?;
            if count == 0 {
                return Ok(None);
            }
            Ok(Some(()))
        });
        match res {
            Ok(Some(())) => return Ok(()),
            Ok(None) => return Err(ERR_RECORD_NOT_FOUND.to_string()),
            Err(e) => {
                last_err = e;
                if attempt < SAVE_TASK_RESULT_ATTEMPTS {
                    retry_sleep(attempt);
                }
            }
        }
    }
    Err(last_err)
}

pub fn save_task_results(
    db: &DbCore,
    task_id: &str,
    client_ids: &[String],
    result: &str,
    exit_code: i32,
    timestamp: DateTime<Utc>,
) -> Result<(), String> {
    if client_ids.is_empty() {
        return Ok(());
    }
    let mut seen = HashSet::with_capacity(client_ids.len());
    let mut unique = Vec::with_capacity(client_ids.len());
    for cid in client_ids {
        if cid.is_empty() || !seen.insert(cid.as_str()) {
            continue;
        }
        unique.push(cid.clone());
    }
    if unique.is_empty() {
        return Ok(());
    }
    let truncated = truncate_task_result(result);
    let ts_str = format_db_time(timestamp);
    let mut last_err = String::new();
    for attempt in 1..=SAVE_TASK_RESULT_ATTEMPTS {
        let res = db.with_conn(|conn| {
            for chunk in unique.chunks(TASK_WRITE_CHUNK_SIZE) {
                let placeholders = vec!["?"; chunk.len()].join(", ");
                let sql = format!(
                    "UPDATE task_results SET result = ?, exit_code = ?, finished_at = ?
                     WHERE task_id = ? AND client IN ({placeholders})"
                );
                let mut vals: Vec<rusqlite::types::Value> = Vec::with_capacity(chunk.len() + 4);
                vals.push(rusqlite::types::Value::Text(truncated.clone()));
                vals.push(rusqlite::types::Value::Integer(exit_code as i64));
                vals.push(rusqlite::types::Value::Text(ts_str.clone()));
                vals.push(rusqlite::types::Value::Text(task_id.to_string()));
                for c in chunk {
                    vals.push(rusqlite::types::Value::Text(c.clone()));
                }
                conn.execute(&sql, rusqlite::params_from_iter(vals.iter()))?;
            }
            Ok(())
        });
        match res {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = e;
                if attempt < SAVE_TASK_RESULT_ATTEMPTS {
                    retry_sleep(attempt);
                }
            }
        }
    }
    Err(last_err)
}

pub fn clear_task_results_by_time_before(db: &DbCore, before: DateTime<Utc>) -> Result<(), String> {
    let cutoff = format_db_time(before);
    db.with_conn(|conn| {
        conn.execute(
            "DELETE FROM task_results WHERE created_at < ?1",
            params![cutoff],
        )?;
        Ok(())
    })
}

pub fn delete_task(db: &DbCore, task_id: &str) -> Result<(), String> {
    if task_id.is_empty() {
        return Ok(());
    }
    db.with_conn_mut(|conn| {
        let tx = conn.transaction()?;
        delete_task_tx(&tx, task_id)?;
        tx.commit()
    })
}

fn delete_task_tx(tx: &Transaction<'_>, task_id: &str) -> Result<(), rusqlite::Error> {
    if task_id.is_empty() {
        return Ok(());
    }
    tx.execute("DELETE FROM task_results WHERE task_id = ?1", params![task_id])?;
    tx.execute("DELETE FROM tasks WHERE task_id = ?1", params![task_id])?;
    Ok(())
}

// ---- Scheduled Exec ----

pub fn list_scheduled_execs(db: &DbCore) -> Result<Vec<ScheduledExec>, String> {
    let sql = format!("{SCHEDULED_EXEC_SELECT} ORDER BY sort_order ASC, created_at DESC, id DESC");
    db.with_conn(|conn| {
        let mut st = conn.prepare(&sql)?;
        let rows = st.query_map([], row_to_scheduled_exec)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    })
}

pub fn get_scheduled_exec(db: &DbCore, id: &str) -> Result<Option<ScheduledExec>, String> {
    let sql = format!("{SCHEDULED_EXEC_SELECT} WHERE id = ?1 LIMIT 1");
    db.with_conn(|conn| {
        conn.query_row(&sql, params![id], row_to_scheduled_exec)
            .optional()
    })
}

pub fn count_scheduled_execs(db: &DbCore) -> Result<usize, String> {
    let n: i64 = db.with_conn(|conn| {
        conn.query_row("SELECT COUNT(*) FROM scheduled_execs", [], |r| r.get(0))
    })?;
    Ok(n.max(0) as usize)
}

pub fn create_scheduled_exec(db: &DbCore, row: &mut ScheduledExec) -> Result<(), String> {
    let clients_json = serde_json::to_string(&row.clients).unwrap_or_else(|_| "[]".to_string());
    let last_str = row.last_run_at.map(format_db_time);
    let next_str = row.next_run_at.map(format_db_time);
    let created_str = format_db_time(row.created_at);
    let updated_str = format_db_time(row.updated_at);
    let sort_order = db.with_conn_mut(|conn| {
        let tx = conn.transaction()?;
        let min_sort: Option<i32> = tx
            .query_row(
                "SELECT sort_order FROM scheduled_execs ORDER BY sort_order ASC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let next_sort = min_sort.map(|m| m - 1).unwrap_or(0);
        tx.execute(
            "INSERT INTO scheduled_execs
             (id, name, command, clients, owner_user_uuid, enabled, disabled_reason, kind,
              interval_minutes, time_of_day, weekday, weekdays, month_day,
              last_run_at, next_run_at, sort_order, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            params![
                row.id,
                row.name,
                row.command,
                clients_json,
                row.owner_user_uuid,
                i32::from(row.enabled),
                row.disabled_reason,
                row.kind,
                row.interval_minutes,
                row.time_of_day,
                row.weekday,
                row.weekdays,
                row.month_day,
                last_str,
                next_str,
                next_sort,
                created_str,
                updated_str,
            ],
        )?;
        tx.commit()?;
        Ok(next_sort)
    })?;
    row.sort_order = sort_order;
    Ok(())
}

pub fn reorder_scheduled_execs(db: &DbCore, ids: &[String]) -> Result<(), String> {
    db.with_conn_mut(|conn| {
        let tx = conn.transaction()?;
        let existing: Vec<String> = {
            let mut st = tx.prepare("SELECT id FROM scheduled_execs")?;
            let rows = st.query_map([], |r| r.get::<_, String>(0))?;
            let mut list = Vec::new();
            for r in rows {
                list.push(r?);
            }
            list
        };
        if existing.len() != ids.len() {
            return Err(rusqlite::Error::InvalidParameterName(
                ERR_SCHEDULED_EXEC_ORDER.to_string(),
            ));
        }
        let mut seen = HashSet::with_capacity(ids.len());
        for id in ids {
            if id.is_empty() || !seen.insert(id.as_str()) {
                return Err(rusqlite::Error::InvalidParameterName(
                    ERR_SCHEDULED_EXEC_ORDER.to_string(),
                ));
            }
        }
        for id in &existing {
            if !seen.contains(id.as_str()) {
                return Err(rusqlite::Error::InvalidParameterName(
                    ERR_SCHEDULED_EXEC_ORDER.to_string(),
                ));
            }
        }
        for (idx, id) in ids.iter().enumerate() {
            tx.execute(
                "UPDATE scheduled_execs SET sort_order = ?1 WHERE id = ?2",
                params![idx as i32, id],
            )?;
        }
        tx.commit()
    })
    .map_err(|e| {
        if e.contains(ERR_SCHEDULED_EXEC_ORDER) {
            ERR_SCHEDULED_EXEC_ORDER.to_string()
        } else {
            e
        }
    })
}

pub fn save_scheduled_exec(db: &DbCore, row: &ScheduledExec) -> Result<(), String> {
    let clients_json = serde_json::to_string(&row.clients).unwrap_or_else(|_| "[]".to_string());
    let last_str = row.last_run_at.map(format_db_time);
    let next_str = row.next_run_at.map(format_db_time);
    let created_str = format_db_time(row.created_at);
    let updated_str = format_db_time(row.updated_at);
    db.with_conn(|conn| {
        conn.execute(
            "INSERT OR REPLACE INTO scheduled_execs
             (id, name, command, clients, owner_user_uuid, enabled, disabled_reason, kind,
              interval_minutes, time_of_day, weekday, weekdays, month_day,
              last_run_at, next_run_at, sort_order, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            params![
                row.id,
                row.name,
                row.command,
                clients_json,
                row.owner_user_uuid,
                i32::from(row.enabled),
                row.disabled_reason,
                row.kind,
                row.interval_minutes,
                row.time_of_day,
                row.weekday,
                row.weekdays,
                row.month_day,
                last_str,
                next_str,
                row.sort_order,
                created_str,
                updated_str,
            ],
        )?;
        Ok(())
    })
}

pub fn list_due_scheduled_execs(
    db: &DbCore,
    now: DateTime<Utc>,
) -> Result<Vec<ScheduledExec>, String> {
    let sql = format!("{SCHEDULED_EXEC_SELECT} WHERE enabled = 1 AND next_run_at IS NOT NULL");
    let rows = db.with_conn(|conn| {
        let mut st = conn.prepare(&sql)?;
        let iter = st.query_map([], row_to_scheduled_exec)?;
        let mut out = Vec::new();
        for r in iter {
            out.push(r?);
        }
        Ok(out)
    })?;
    let mut due: Vec<ScheduledExec> = rows
        .into_iter()
        .filter(|r| r.next_run_at.map_or(false, |t| t <= now))
        .collect();
    due.sort_by(|a, b| {
        let ta = a.next_run_at.unwrap_or(DateTime::UNIX_EPOCH);
        let tb = b.next_run_at.unwrap_or(DateTime::UNIX_EPOCH);
        ta.cmp(&tb).then_with(|| a.id.cmp(&b.id))
    });
    Ok(due)
}

pub fn claim_scheduled_exec(
    db: &DbCore,
    id: &str,
    expected_next: DateTime<Utc>,
    next: DateTime<Utc>,
    last: DateTime<Utc>,
) -> Result<bool, String> {
    let next_str = format_db_time(next);
    let last_str = format_db_time(last);
    let updated_str = format_db_time(Utc::now());
    let select_sql = format!("{SCHEDULED_EXEC_SELECT} WHERE id = ?1 AND enabled = 1 LIMIT 1");
    db.with_conn_mut(|conn| {
        let tx = conn.transaction()?;
        let row: Option<ScheduledExec> = tx
            .query_row(&select_sql, params![id], row_to_scheduled_exec)
            .optional()?;
        let Some(row) = row else {
            return Ok(false);
        };
        let Some(cur_next) = row.next_run_at else {
            return Ok(false);
        };
        if cur_next.timestamp_nanos_opt() != expected_next.timestamp_nanos_opt()
            && cur_next.timestamp() != expected_next.timestamp()
        {
            return Ok(false);
        }
        if cur_next != expected_next {
            return Ok(false);
        }
        let affected = tx.execute(
            "UPDATE scheduled_execs SET next_run_at = ?1, last_run_at = ?2, updated_at = ?3 WHERE id = ?4",
            params![next_str, last_str, updated_str, id],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    })
}

pub fn set_scheduled_exec_enabled(
    db: &DbCore,
    id: &str,
    enabled: bool,
    reason: &str,
    owner: &str,
    next: Option<DateTime<Utc>>,
) -> Result<(), String> {
    let updated_str = format_db_time(Utc::now());
    let mut sets = vec![
        "enabled = ?".to_string(),
        "disabled_reason = ?".to_string(),
        "updated_at = ?".to_string(),
    ];
    let mut vals: Vec<rusqlite::types::Value> = vec![
        rusqlite::types::Value::Integer(i64::from(enabled)),
        rusqlite::types::Value::Text(reason.to_string()),
        rusqlite::types::Value::Text(updated_str),
    ];
    if !owner.is_empty() {
        sets.push("owner_user_uuid = ?".to_string());
        vals.push(rusqlite::types::Value::Text(owner.to_string()));
    }
    if let Some(t) = next {
        sets.push("next_run_at = ?".to_string());
        vals.push(rusqlite::types::Value::Text(format_db_time(t)));
    }
    vals.push(rusqlite::types::Value::Text(id.to_string()));
    let sql = format!("UPDATE scheduled_execs SET {} WHERE id = ?", sets.join(", "));
    let affected = db.with_conn(|conn| {
        conn.execute(&sql, rusqlite::params_from_iter(vals.iter()))
    })?;
    if affected == 0 {
        return Err(ERR_RECORD_NOT_FOUND.to_string());
    }
    Ok(())
}

pub fn disable_scheduled_execs(
    db: &DbCore,
    owner: &str,
    all: bool,
    reason: &str,
) -> Result<Vec<String>, String> {
    let rows = db.with_conn(|conn| {
        let mut out = Vec::new();
        if all {
            let mut st = conn.prepare("SELECT id, name FROM scheduled_execs WHERE enabled = 1")?;
            let iter = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            for r in iter {
                out.push(r?);
            }
        } else {
            let mut st = conn.prepare(
                "SELECT id, name FROM scheduled_execs WHERE enabled = 1 AND owner_user_uuid = ?1",
            )?;
            let iter = st.query_map(params![owner], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            for r in iter {
                out.push(r?);
            }
        }
        Ok(out)
    })?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let updated_str = format_db_time(Utc::now());
    let placeholders = vec!["?"; rows.len()].join(", ");
    let sql = format!(
        "UPDATE scheduled_execs SET enabled = 0, disabled_reason = ?, updated_at = ? WHERE id IN ({placeholders})"
    );
    let mut vals: Vec<rusqlite::types::Value> = Vec::with_capacity(rows.len() + 2);
    vals.push(rusqlite::types::Value::Text(reason.to_string()));
    vals.push(rusqlite::types::Value::Text(updated_str));
    let mut names = Vec::with_capacity(rows.len());
    for (id, name) in rows {
        vals.push(rusqlite::types::Value::Text(id));
        names.push(name);
    }
    db.with_conn(|conn| {
        conn.execute(&sql, rusqlite::params_from_iter(vals.iter()))?;
        Ok(())
    })?;
    Ok(names)
}

pub fn stop_scheduled_execs_for_remote_off(
    db: &DbCore,
    reason: &str,
) -> Result<Vec<String>, String> {
    let rows = list_scheduled_execs(db)?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let mut ids = Vec::new();
    let mut names = Vec::new();
    for row in rows {
        if row.enabled || row.disabled_reason != reason {
            ids.push(row.id);
            if row.enabled {
                names.push(row.name);
            }
        }
    }
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let updated_str = format_db_time(Utc::now());
    let placeholders = vec!["?"; ids.len()].join(", ");
    let sql = format!(
        "UPDATE scheduled_execs SET enabled = 0, disabled_reason = ?, updated_at = ? WHERE id IN ({placeholders})"
    );
    let mut vals: Vec<rusqlite::types::Value> = Vec::with_capacity(ids.len() + 2);
    vals.push(rusqlite::types::Value::Text(reason.to_string()));
    vals.push(rusqlite::types::Value::Text(updated_str));
    for id in ids {
        vals.push(rusqlite::types::Value::Text(id));
    }
    db.with_conn(|conn| {
        conn.execute(&sql, rusqlite::params_from_iter(vals.iter()))?;
        Ok(())
    })?;
    Ok(names)
}

pub fn delete_scheduled_exec(db: &DbCore, id: &str) -> Result<Vec<String>, String> {
    db.with_conn_mut(|conn| {
        let tx = conn.transaction()?;
        let task_ids: Vec<String> = {
            let mut st = tx.prepare(
                "SELECT task_id FROM scheduled_exec_runs WHERE schedule_id = ?1 AND task_id <> ''",
            )?;
            let iter = st.query_map(params![id], |r| r.get::<_, String>(0))?;
            let mut list = Vec::new();
            for r in iter {
                list.push(r?);
            }
            list
        };
        for tid in &task_ids {
            delete_task_tx(&tx, tid)?;
        }
        tx.execute(
            "DELETE FROM scheduled_exec_runs WHERE schedule_id = ?1",
            params![id],
        )?;
        tx.execute("DELETE FROM scheduled_execs WHERE id = ?1", params![id])?;
        tx.commit()?;
        Ok(task_ids)
    })
}

pub fn insert_scheduled_exec_run(db: &DbCore, run: &ScheduledExecRun) -> Result<(), String> {
    if run.schedule_id.is_empty() {
        return Err("scheduled run is missing".to_string());
    }
    let started_str = format_db_time(run.started_at);
    db.with_conn_mut(|conn| {
        let tx = conn.transaction()?;
        let count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM scheduled_execs WHERE id = ?1",
            params![run.schedule_id],
            |r| r.get(0),
        )?;
        if count == 0 {
            return Err(rusqlite::Error::InvalidParameterName(
                ERR_SCHEDULE_GONE.to_string(),
            ));
        }
        tx.execute(
            "INSERT INTO scheduled_exec_runs
             (id, schedule_id, task_id, status, note, sent, queued, offline, failed, started_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                run.id,
                run.schedule_id,
                run.task_id,
                run.status,
                run.note,
                run.sent,
                run.queued,
                run.offline,
                run.failed,
                started_str,
            ],
        )?;
        tx.commit()
    })
    .map_err(|e| {
        if e.contains(ERR_SCHEDULE_GONE) {
            ERR_SCHEDULE_GONE.to_string()
        } else {
            e
        }
    })
}

pub fn update_scheduled_exec_run(db: &DbCore, run: &ScheduledExecRun) -> Result<(), String> {
    if run.id.is_empty() {
        return Err("scheduled run is missing".to_string());
    }
    db.with_conn(|conn| {
        conn.execute(
            "UPDATE scheduled_exec_runs
             SET status = ?1, note = ?2, sent = ?3, queued = ?4, offline = ?5, failed = ?6
             WHERE id = ?7",
            params![
                run.status,
                run.note,
                run.sent,
                run.queued,
                run.offline,
                run.failed,
                run.id,
            ],
        )?;
        Ok(())
    })
}

pub fn list_scheduled_exec_runs(
    db: &DbCore,
    schedule_id: &str,
    limit: usize,
) -> Result<Vec<ScheduledExecRun>, String> {
    let lim = if limit == 0 { 50 } else { limit } as i64;
    let sql = format!(
        "{SCHEDULED_EXEC_RUN_SELECT} WHERE schedule_id = ?1 ORDER BY started_at DESC, id DESC LIMIT ?2"
    );
    db.with_conn(|conn| {
        let mut st = conn.prepare(&sql)?;
        let iter = st.query_map(params![schedule_id, lim], row_to_scheduled_exec_run)?;
        let mut out = Vec::new();
        for r in iter {
            out.push(r?);
        }
        Ok(out)
    })
}

pub fn latest_scheduled_exec_runs(
    db: &DbCore,
    ids: &[String],
) -> Result<HashMap<String, ScheduledExecRun>, String> {
    let mut out = HashMap::with_capacity(ids.len());
    if ids.is_empty() {
        return Ok(out);
    }
    let placeholders = vec!["?"; ids.len()].join(", ");
    let sql = format!(
        "{SCHEDULED_EXEC_RUN_SELECT} WHERE schedule_id IN ({placeholders}) ORDER BY started_at DESC, id DESC"
    );
    let rows = db.with_conn(|conn| {
        let mut st = conn.prepare(&sql)?;
        let iter = st.query_map(rusqlite::params_from_iter(ids.iter()), row_to_scheduled_exec_run)?;
        let mut list = Vec::new();
        for r in iter {
            list.push(r?);
        }
        Ok(list)
    })?;
    for row in rows {
        out.entry(row.schedule_id.clone()).or_insert(row);
    }
    Ok(out)
}

pub fn list_scheduled_exec_ids(
    db: &DbCore,
    owner: &str,
    all: bool,
) -> Result<Vec<String>, String> {
    db.with_conn(|conn| {
        let mut out = Vec::new();
        if all {
            let mut st = conn.prepare("SELECT id FROM scheduled_execs")?;
            let iter = st.query_map([], |r| r.get::<_, String>(0))?;
            for r in iter {
                out.push(r?);
            }
        } else {
            let mut st =
                conn.prepare("SELECT id FROM scheduled_execs WHERE owner_user_uuid = ?1")?;
            let iter = st.query_map(params![owner], |r| r.get::<_, String>(0))?;
            for r in iter {
                out.push(r?);
            }
        }
        Ok(out)
    })
}

pub fn scheduled_exec_task_ids(
    db: &DbCore,
    schedule_ids: &[String],
) -> Result<Vec<String>, String> {
    if schedule_ids.is_empty() {
        return Ok(Vec::new());
    }
    let placeholders = vec!["?"; schedule_ids.len()].join(", ");
    let sql = format!(
        "SELECT DISTINCT task_id FROM scheduled_exec_runs
         WHERE schedule_id IN ({placeholders}) AND task_id <> ''"
    );
    db.with_conn(|conn| {
        let mut st = conn.prepare(&sql)?;
        let iter = st.query_map(
            rusqlite::params_from_iter(schedule_ids.iter()),
            |r| r.get::<_, String>(0),
        )?;
        let mut out = Vec::new();
        for r in iter {
            out.push(r?);
        }
        Ok(out)
    })
}

pub fn scheduled_exec_busy(db: &DbCore, schedule_id: &str) -> Result<bool, String> {
    db.with_conn(|conn| {
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM task_results tr
             INNER JOIN scheduled_exec_runs r ON r.task_id = tr.task_id
             WHERE r.schedule_id = ?1 AND r.status = ?2 AND r.task_id <> ''
               AND tr.finished_at IS NULL",
            params![schedule_id, SCHEDULED_EXEC_RUN_DISPATCHED],
            |r| r.get(0),
        )?;
        Ok(count > 0)
    })
}

pub fn prune_scheduled_exec_runs(
    db: &DbCore,
    schedule_id: &str,
    keep: usize,
) -> Result<(), String> {
    let sql = format!(
        "{SCHEDULED_EXEC_RUN_SELECT} WHERE schedule_id = ?1 ORDER BY started_at DESC, id DESC"
    );
    let runs = db.with_conn(|conn| {
        let mut st = conn.prepare(&sql)?;
        let iter = st.query_map(params![schedule_id], row_to_scheduled_exec_run)?;
        let mut out = Vec::new();
        for r in iter {
            out.push(r?);
        }
        Ok(out)
    })?;
    let active = unfinished_task_ids(db, &runs)?;
    let stale = runs_past_history(&runs, &active, keep);
    if stale.is_empty() {
        return Ok(());
    }
    db.with_conn_mut(|conn| {
        let tx = conn.transaction()?;
        let mut ids = Vec::with_capacity(stale.len());
        for run in &stale {
            ids.push(run.id.clone());
            if !run.task_id.is_empty() && !active.contains(&run.task_id) {
                delete_task_tx(&tx, &run.task_id)?;
            }
        }
        let placeholders = vec!["?"; ids.len()].join(", ");
        let del_sql = format!("DELETE FROM scheduled_exec_runs WHERE id IN ({placeholders})");
        tx.execute(&del_sql, rusqlite::params_from_iter(ids.iter()))?;
        tx.commit()
    })
}

fn unfinished_task_ids(
    db: &DbCore,
    runs: &[ScheduledExecRun],
) -> Result<HashSet<String>, String> {
    let mut ids: Vec<String> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    for run in runs {
        if !run.task_id.is_empty() && seen.insert(run.task_id.as_str()) {
            ids.push(run.task_id.clone());
        }
    }
    if ids.is_empty() {
        return Ok(HashSet::new());
    }
    let placeholders = vec!["?"; ids.len()].join(", ");
    let sql = format!(
        "SELECT DISTINCT task_id FROM task_results WHERE task_id IN ({placeholders}) AND finished_at IS NULL"
    );
    db.with_conn(|conn| {
        let mut st = conn.prepare(&sql)?;
        let iter = st.query_map(rusqlite::params_from_iter(ids.iter()), |r| {
            r.get::<_, String>(0)
        })?;
        let mut active = HashSet::new();
        for r in iter {
            active.insert(r?);
        }
        Ok(active)
    })
}

fn runs_past_history(
    runs: &[ScheduledExecRun],
    active: &HashSet<String>,
    keep: usize,
) -> Vec<ScheduledExecRun> {
    let finished: Vec<ScheduledExecRun> = runs
        .iter()
        .filter(|r| r.task_id.is_empty() || !active.contains(&r.task_id))
        .cloned()
        .collect();
    if finished.len() <= keep {
        return Vec::new();
    }
    finished[keep..].to_vec()
}
