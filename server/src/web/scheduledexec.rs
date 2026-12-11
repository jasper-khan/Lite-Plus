use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};

use crate::database::accounts::{AccountError, AccountService};
use crate::database::auditlog;
use crate::database::clients::ClientService;
use crate::database::config::ConfigStore;
use crate::database::dbcore::DbCore;
use crate::database::metricstore::MetricStoreService;
use crate::database::models::{
    Client, ScheduledExec, ScheduledExecRun, SCHEDULED_EXEC_REASON_REMOTE_OFF,
    SCHEDULED_EXEC_REASON_SECURITY, SCHEDULED_EXEC_RUN_DISPATCHED, SCHEDULED_EXEC_RUN_FAILED,
    SCHEDULED_EXEC_RUN_SKIPPED,
};
use crate::database::tasks;
use crate::protocol::v2;
use crate::utils::{execschedule, log, random};
use crate::web::agent::{self, AgentHub};
use crate::web::remote::{agent_remote_allowed, remote_management_enabled};
use crate::web::remotectl::RemoteCtlService;

pub const NOTE_STILL_RUNNING: &str = "still_running";
pub const NOTE_NO_TARGETS: &str = "no_targets";
pub const NOTE_NO_CLIENTS: &str = "no_clients";
pub const NOTE_CREATE_FAILED: &str = "create_failed";
pub const NOTE_REMOTE_CLOSED: &str = "remote_closed";
pub const NOTE_PERSIST_ERROR: &str = "persist_error";
pub const NOTE_SUPERSEDED: &str = "superseded";

pub const ERR_NOT_FOUND: &str = "scheduled task not found";
pub const ERR_REMOTE_DISABLED: &str = "站点未启用远程管理";

#[derive(Debug, Clone, Default)]
pub struct DispatchOutcome {
    pub task_id: String,
    pub status: String,
    pub note: String,
    pub sent: i32,
    pub queued: i32,
    pub offline: i32,
    pub failed: i32,
    pub delivered: bool,
}

pub struct ScheduledExecService {
    db: Arc<DbCore>,
    config: Arc<ConfigStore>,
    accounts: Arc<AccountService>,
    clients: Arc<ClientService>,
    metrics: Arc<MetricStoreService>,
    agent_hub: Arc<AgentHub>,
    remotectl: Arc<RemoteCtlService>,
    tick_mu: Mutex<()>,
    /// Serializes schedule saves and security stops.
    /// Lock order: `mutate_mu` BEFORE `agent_hub::remote_delivery_mu`; never held across `dispatch`.
    mutate_mu: Mutex<HashMap<String, u64>>,
}

impl ScheduledExecService {
    pub fn new(
        db: Arc<DbCore>,
        config: Arc<ConfigStore>,
        accounts: Arc<AccountService>,
        clients: Arc<ClientService>,
        metrics: Arc<MetricStoreService>,
        agent_hub: Arc<AgentHub>,
        remotectl: Arc<RemoteCtlService>,
    ) -> Self {
        Self {
            db,
            config,
            accounts,
            clients,
            metrics,
            agent_hub,
            remotectl,
            tick_mu: Mutex::new(()),
            mutate_mu: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_mutation<R>(&self, f: impl FnOnce(&mut HashMap<String, u64>) -> R) -> R {
        let mut stop_gen = self.mutate_mu.lock().unwrap();
        f(&mut stop_gen)
    }

    pub fn peek_stop_gen(stop_gen: &HashMap<String, u64>, id: &str) -> u64 {
        stop_gen.get(id).copied().unwrap_or(0)
    }

    pub fn note_stopped(stop_gen: &mut HashMap<String, u64>, id: &str) {
        if id.is_empty() {
            return;
        }
        let entry = stop_gen.entry(id.to_string()).or_insert(0);
        *entry = entry.wrapping_add(1);
    }

    pub fn run_still_current(&self, id: &str, captured: u64) -> bool {
        let g = self.mutate_mu.lock().unwrap();
        g.get(id).copied().unwrap_or(0) == captured
    }

    pub fn cancel_pending_delivery(&self, schedule_ids: &[String]) -> Result<(), String> {
        let task_ids = tasks::scheduled_exec_task_ids(&self.db, schedule_ids)?;
        if task_ids.is_empty() {
            return Ok(());
        }
        let removed = self
            .agent_hub
            .drain_remote_delivery(|| self.agent_hub.remove_exec_events_by_task_ids(&task_ids));
        let mut errs = Vec::new();
        for item in removed {
            if item.event.handed_off {
                continue;
            }
            let tid = agent::exec_task_id(&item.event);
            if tid.is_empty() || item.uuid.is_empty() {
                continue;
            }
            if let Err(e) = tasks::cancel_undelivered_task_result(
                &self.db,
                &tid,
                &item.uuid,
                v2::SCHEDULED_EXEC_STOPPED_TASK_RESULT,
            ) {
                errs.push(e);
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }

    pub fn drop_queued_exec(&self, task_ids: &[String]) {
        if task_ids.is_empty() {
            return;
        }
        self.agent_hub
            .drain_remote_delivery(|| self.agent_hub.remove_exec_events_by_task_ids(task_ids));
    }

    pub fn stop_for_owner(&self, user_uuid: &str) -> Result<(), String> {
        let mut names = Vec::new();
        let mut_res: Result<(), String> = self.with_mutation(|stop_gen| {
            self.remotectl.revoke_user(user_uuid);
            names = tasks::disable_scheduled_execs(
                &self.db,
                user_uuid,
                false,
                SCHEDULED_EXEC_REASON_SECURITY,
            )?;
            let ids = tasks::list_scheduled_exec_ids(&self.db, user_uuid, false)?;
            for id in &ids {
                Self::note_stopped(stop_gen, id);
            }
            Ok(())
        });
        self.audit_stopped(&names);
        let list_res = tasks::list_scheduled_exec_ids(&self.db, user_uuid, false);
        let cancel_res = match &list_res {
            Ok(ids) => self.cancel_pending_delivery(ids),
            Err(_) => Ok(()),
        };
        mut_res?;
        list_res.map(|_| ())?;
        cancel_res
    }

    pub fn stop_for_remote_off(&self) -> Result<(), String> {
        let mut names = Vec::new();
        let mut_res: Result<(), String> = self.with_mutation(|stop_gen| {
            names = tasks::stop_scheduled_execs_for_remote_off(
                &self.db,
                SCHEDULED_EXEC_REASON_REMOTE_OFF,
            )?;
            let ids = tasks::list_scheduled_exec_ids(&self.db, "", true)?;
            for id in &ids {
                Self::note_stopped(stop_gen, id);
            }
            Ok(())
        });
        self.audit_stopped(&names);
        let list_res = tasks::list_scheduled_exec_ids(&self.db, "", true);
        let cancel_res = match &list_res {
            Ok(ids) => self.cancel_pending_delivery(ids),
            Err(_) => Ok(()),
        };
        mut_res?;
        list_res.map(|_| ())?;
        cancel_res
    }

    fn audit_stopped(&self, names: &[String]) {
        for name in names {
            if name.is_empty() {
                continue;
            }
            auditlog::event_pairs(
                &self.db,
                "",
                "",
                "warn",
                "audit.scheduled_exec_stop",
                &[("name", name)],
            );
        }
    }

    pub fn tick(&self) {
        if !remote_management_enabled(&self.config) {
            return;
        }
        let _tick_guard = self.tick_mu.lock().unwrap();
        if !remote_management_enabled(&self.config) {
            return;
        }
        let now = Utc::now();
        let due = match tasks::list_due_scheduled_execs(&self.db, now) {
            Ok(rows) => rows,
            Err(e) => {
                log::error("schedule", &format!("failed to list scheduled exec: {e}"));
                return;
            }
        };
        for row in due {
            self.fire(&row.id, now, "", "");
        }
    }

    fn owner_missing(&self, user_uuid: &str) -> Result<bool, String> {
        if user_uuid.is_empty() {
            return Ok(true);
        }
        match self.accounts.get_user_by_uuid(user_uuid) {
            Ok(_) => Ok(false),
            Err(AccountError::NotFound(_)) => Ok(true),
            Err(e) => Err(e.to_string()),
        }
    }

    fn fire(&self, id: &str, now: DateTime<Utc>, actor: &str, ip: &str) {
        if !remote_management_enabled(&self.config) {
            return;
        }
        let row = match tasks::get_scheduled_exec(&self.db, id) {
            Ok(Some(r)) if r.enabled => r,
            Ok(_) => return,
            Err(e) => {
                log::error("schedule", &format!("failed to load scheduled exec {id}: {e}"));
                return;
            }
        };
        match self.owner_missing(&row.owner_user_uuid) {
            Ok(true) => {
                if let Err(e) = self.stop_for_owner(&row.owner_user_uuid) {
                    log::error(
                        "schedule",
                        &format!("failed to disable scheduled exec {id} for a missing owner: {e}"),
                    );
                }
                return;
            }
            Ok(false) => {}
            Err(e) => {
                log::error(
                    "schedule",
                    &format!("failed to check scheduled exec owner {id}: {e}"),
                );
                return;
            }
        }

        let mut snapshot: Option<ScheduledExec> = None;
        let mut next_at: Option<DateTime<Utc>> = None;
        let mut claimed = false;
        let mut busy = false;
        let mut invalid = false;

        let claim_res: Result<(), String> = self.with_mutation(|_stop_gen| {
            let Some(current) = tasks::get_scheduled_exec(&self.db, id)? else {
                return Ok(());
            };
            if !current.enabled || !remote_management_enabled(&self.config) {
                return Ok(());
            }
            let Some(expected) = current.next_run_at else {
                return Ok(());
            };
            if expected > now {
                return Ok(());
            }
            let spec = execschedule::Spec {
                kind: current.kind.clone(),
                interval_minutes: current.interval_minutes,
                time_of_day: current.time_of_day.clone(),
                weekday: current.weekday,
                weekdays: execschedule::parse_weekdays(&current.weekdays),
                month_day: current.month_day,
            };
            let next = match execschedule::next(spec, now, execschedule::beijing_offset()) {
                Ok(t) => t,
                Err(e) => {
                    invalid = true;
                    log::error(
                        "schedule",
                        &format!("scheduled exec {id} has an invalid schedule: {e}"),
                    );
                    return tasks::set_scheduled_exec_enabled(&self.db, id, false, "", "", None);
                }
            };
            busy = tasks::scheduled_exec_busy(&self.db, id)?;
            claimed = tasks::claim_scheduled_exec(&self.db, id, expected, next, now)?;
            next_at = Some(next);
            snapshot = Some(current);
            Ok(())
        });

        if let Err(ref e) = claim_res {
            log::error("schedule", &format!("failed to claim scheduled exec {id}: {e}"));
        }
        if invalid {
            if let Err(e) = self.cancel_pending_delivery(&[id.to_string()]) {
                log::error(
                    "schedule",
                    &format!("failed to cancel queued command for invalid scheduled exec {id}: {e}"),
                );
            }
            return;
        }
        if claim_res.is_err() || !claimed {
            return;
        }
        let Some(snap) = snapshot else { return };
        let Some(claimed_next) = next_at else { return };

        if busy {
            self.record_run(
                &snap,
                &DispatchOutcome {
                    status: SCHEDULED_EXEC_RUN_SKIPPED.to_string(),
                    note: NOTE_STILL_RUNNING.to_string(),
                    ..Default::default()
                },
                now,
            );
            return;
        }

        let command = snap.command.clone();
        let clients = snap.clients.clone();
        let mut run_holder: Option<ScheduledExecRun> = None;

        let dispatch_res = self.dispatch(
            &command,
            &clients,
            || {
                let Ok(Some(cur)) = tasks::get_scheduled_exec(&self.db, id) else {
                    return false;
                };
                if !cur.enabled || cur.command != command || cur.clients != clients {
                    return false;
                }
                cur.next_run_at
                    .map(|t| t.timestamp() == claimed_next.timestamp())
                    .unwrap_or(false)
            },
            |task_id| {
                let run_id = random::generate_random_string(16);
                if run_id.is_empty() {
                    return Err("failed to allocate a run id".to_string());
                }
                let next_run = ScheduledExecRun {
                    id: run_id,
                    schedule_id: snap.id.clone(),
                    task_id: task_id.to_string(),
                    status: SCHEDULED_EXEC_RUN_DISPATCHED.to_string(),
                    note: String::new(),
                    sent: 0,
                    queued: 0,
                    offline: 0,
                    failed: 0,
                    started_at: now,
                };
                tasks::insert_scheduled_exec_run(&self.db, &next_run)?;
                run_holder = Some(next_run);
                Ok(())
            },
        );

        let (outcome, dispatch_ok) = match dispatch_res {
            Ok(o) => (o, true),
            Err((o, e)) => {
                log::error("schedule", &format!("scheduled exec {id} dispatch: {e}"));
                (o, false)
            }
        };

        if let Some(mut run) = run_holder {
            apply_run(&mut run, &outcome);
            if let Err(e) = tasks::update_scheduled_exec_run(&self.db, &run) {
                log::error(
                    "schedule",
                    &format!("failed to update scheduled exec run {id}: {e}"),
                );
            }
            if let Err(e) =
                tasks::prune_scheduled_exec_runs(&self.db, &snap.id, execschedule::RUN_HISTORY)
            {
                log::error(
                    "schedule",
                    &format!("failed to prune scheduled exec runs {id}: {e}"),
                );
            }
        } else if dispatch_ok {
            self.record_run(&snap, &outcome, now);
        }

        if outcome.delivered {
            auditlog::event_pairs(
                &self.db,
                ip,
                actor,
                "warn",
                "audit.scheduled_exec_run",
                &[("name", &snap.name), ("id", &outcome.task_id)],
            );
        }
    }

    pub fn run_now<F>(
        &self,
        id: &str,
        command: &str,
        client_ids: &[String],
        actor: &str,
        ip: &str,
        captured: u64,
        allow: F,
    ) -> Result<ScheduledExecRun, String>
    where
        F: Fn() -> bool,
    {
        if !remote_management_enabled(&self.config) {
            return Err(ERR_REMOTE_DISABLED.to_string());
        }
        let Some(row) = tasks::get_scheduled_exec(&self.db, id)? else {
            return Err(ERR_NOT_FOUND.to_string());
        };
        let now = Utc::now();
        let mut run_holder: Option<ScheduledExecRun> = None;

        let dispatch_res = self.dispatch(
            command,
            client_ids,
            || self.run_still_current(id, captured) && allow(),
            |task_id| {
                let run_id = random::generate_random_string(16);
                if run_id.is_empty() {
                    return Err("failed to allocate a run id".to_string());
                }
                let next_run = ScheduledExecRun {
                    id: run_id,
                    schedule_id: row.id.clone(),
                    task_id: task_id.to_string(),
                    status: SCHEDULED_EXEC_RUN_DISPATCHED.to_string(),
                    note: String::new(),
                    sent: 0,
                    queued: 0,
                    offline: 0,
                    failed: 0,
                    started_at: now,
                };
                tasks::insert_scheduled_exec_run(&self.db, &next_run)?;
                run_holder = Some(next_run);
                Ok(())
            },
        );

        let (outcome, dispatch_err) = match dispatch_res {
            Ok(o) => (o, None),
            Err((o, e)) => (o, Some(e)),
        };

        if let Some(ref mut run) = run_holder {
            apply_run(run, &outcome);
            tasks::update_scheduled_exec_run(&self.db, run)?;
            if let Err(e) =
                tasks::prune_scheduled_exec_runs(&self.db, &row.id, execschedule::RUN_HISTORY)
            {
                log::error(
                    "schedule",
                    &format!("failed to prune scheduled exec runs {}: {e}", row.id),
                );
            }
        } else if !outcome.status.is_empty() && dispatch_err.is_none() {
            let run_id = random::generate_random_string(16);
            if run_id.is_empty() {
                return Err("failed to allocate a run id".to_string());
            }
            let run = ScheduledExecRun {
                id: run_id,
                schedule_id: row.id.clone(),
                task_id: String::new(),
                status: outcome.status.clone(),
                note: outcome.note.clone(),
                sent: 0,
                queued: 0,
                offline: 0,
                failed: 0,
                started_at: now,
            };
            tasks::insert_scheduled_exec_run(&self.db, &run)?;
            run_holder = Some(run);
        }

        if outcome.delivered {
            auditlog::event_pairs(
                &self.db,
                ip,
                actor,
                "warn",
                "audit.scheduled_exec_run",
                &[("name", &row.name), ("id", &outcome.task_id)],
            );
        }

        if let Some(err) = dispatch_err {
            return Err(err);
        }
        run_holder.ok_or_else(|| "Failed to run scheduled task".to_string())
    }

    fn record_run(&self, row: &ScheduledExec, outcome: &DispatchOutcome, now: DateTime<Utc>) {
        if outcome.status.is_empty() {
            return;
        }
        let run_id = random::generate_random_string(16);
        if run_id.is_empty() {
            log::error(
                "schedule",
                &format!("failed to allocate a run id for scheduled exec {}", row.id),
            );
            return;
        }
        let run = ScheduledExecRun {
            id: run_id,
            schedule_id: row.id.clone(),
            task_id: outcome.task_id.clone(),
            status: outcome.status.clone(),
            note: outcome.note.clone(),
            sent: outcome.sent,
            queued: outcome.queued,
            offline: outcome.offline,
            failed: outcome.failed,
            started_at: now,
        };
        if let Err(e) = tasks::insert_scheduled_exec_run(&self.db, &run) {
            log::error(
                "schedule",
                &format!("failed to save scheduled exec run {}: {e}", row.id),
            );
            return;
        }
        if let Err(e) =
            tasks::prune_scheduled_exec_runs(&self.db, &row.id, execschedule::RUN_HISTORY)
        {
            log::error(
                "schedule",
                &format!("failed to prune scheduled exec runs {}: {e}", row.id),
            );
        }
    }

    pub fn dispatch<A, B>(
        &self,
        command: &str,
        client_ids: &[String],
        allow: A,
        mut bind: B,
    ) -> Result<DispatchOutcome, (DispatchOutcome, String)>
    where
        A: Fn() -> bool,
        B: FnMut(&str) -> Result<(), String>,
    {
        let uuids = unique_trimmed_uuids(client_ids);
        if uuids.is_empty() {
            return Ok(DispatchOutcome {
                status: SCHEDULED_EXEC_RUN_FAILED.to_string(),
                note: NOTE_NO_TARGETS.to_string(),
                ..Default::default()
            });
        }
        if !remote_management_enabled(&self.config) {
            return Ok(DispatchOutcome {
                status: SCHEDULED_EXEC_RUN_FAILED.to_string(),
                note: NOTE_REMOTE_CLOSED.to_string(),
                ..Default::default()
            });
        }
        let known_list = self
            .clients
            .get_client_basic_info_by_uuids(&uuids)
            .map_err(|e| (DispatchOutcome::default(), e))?;
        let known: HashMap<String, Client> = known_list
            .into_iter()
            .map(|c| (c.uuid.clone(), c))
            .collect();

        let (live, queued, offline, unavailable) = classify_targets(&uuids, &known, &self.agent_hub);
        let task_id = random::generate_random_string(16);
        if task_id.is_empty() {
            return Err((
                DispatchOutcome::default(),
                "failed to create task id".to_string(),
            ));
        }

        let mut all = Vec::with_capacity(live.len() + queued.len() + offline.len() + unavailable.len());
        all.extend(live.iter().cloned());
        all.extend(queued.iter().cloned());
        all.extend(offline.iter().cloned());
        all.extend(unavailable.iter().cloned());

        if let Err(e) = tasks::create_task(&self.db, &task_id, &all, command) {
            return Err((
                DispatchOutcome {
                    status: SCHEDULED_EXEC_RUN_FAILED.to_string(),
                    note: NOTE_CREATE_FAILED.to_string(),
                    ..Default::default()
                },
                e,
            ));
        }

        let mut outcome = DispatchOutcome {
            task_id: task_id.clone(),
            status: SCHEDULED_EXEC_RUN_DISPATCHED.to_string(),
            note: String::new(),
            sent: 0,
            queued: 0,
            offline: offline.len() as i32,
            failed: unavailable.len() as i32,
            delivered: false,
        };
        let finished = Utc::now();

        if live.is_empty() && queued.is_empty() {
            if let Err(e) = bind(&task_id) {
                let _ = tasks::delete_task(&self.db, &task_id);
                return Err((
                    DispatchOutcome {
                        task_id,
                        status: SCHEDULED_EXEC_RUN_FAILED.to_string(),
                        note: NOTE_CREATE_FAILED.to_string(),
                        ..Default::default()
                    },
                    e,
                ));
            }
            if let Err(e) =
                persist_terminal_results(&self.db, &task_id, &offline, &[], &unavailable, finished)
            {
                outcome.note = NOTE_PERSIST_ERROR.to_string();
                return Err((outcome, e));
            }
            outcome.status = SCHEDULED_EXEC_RUN_SKIPPED.to_string();
            outcome.note = NOTE_NO_CLIENTS.to_string();
            return Ok(outcome);
        }

        if let Err(e) = bind(&task_id) {
            let _ = tasks::delete_task(&self.db, &task_id);
            return Err((
                DispatchOutcome {
                    task_id,
                    status: SCHEDULED_EXEC_RUN_FAILED.to_string(),
                    note: NOTE_CREATE_FAILED.to_string(),
                    ..Default::default()
                },
                e,
            ));
        }

        let mut sent = Vec::new();
        let mut actually_queued = Vec::new();
        let mut delivery_failed = Vec::new();
        let mut schedule_blocked = false;
        let payload = v2::ExecParams {
            task_id: task_id.clone(),
            command: command.to_string(),
        };

        let delivered = self.agent_hub.guard_remote_delivery(
            || {
                if !remote_management_enabled(&self.config) {
                    return false;
                }
                if !allow() {
                    schedule_blocked = true;
                    return false;
                }
                true
            },
            || {
                for uuid in live.iter().chain(queued.iter()) {
                    let blocked = self.metrics.entity_writes_blocked(uuid);
                    let (q_ok, notified) =
                        self.agent_hub.dispatch_v2_exec_event(uuid, &payload, blocked);
                    if !q_ok {
                        delivery_failed.push(uuid.clone());
                    } else if notified {
                        sent.push(uuid.clone());
                    } else {
                        actually_queued.push(uuid.clone());
                    }
                }
            },
        );

        if !delivered {
            let result_text = if schedule_blocked {
                outcome.status = SCHEDULED_EXEC_RUN_SKIPPED.to_string();
                outcome.note = NOTE_SUPERSEDED.to_string();
                v2::SCHEDULED_EXEC_STOPPED_TASK_RESULT
            } else {
                outcome.status = SCHEDULED_EXEC_RUN_FAILED.to_string();
                outcome.note = NOTE_REMOTE_CLOSED.to_string();
                v2::REMOTE_MANAGEMENT_CLOSED_TASK_RESULT
            };
            if let Err(e) = cancel_task_clients(&self.db, &task_id, &all, result_text) {
                return Err((outcome, e));
            }
            outcome.sent = 0;
            outcome.queued = 0;
            return Ok(outcome);
        }

        let mut combined_failed = unavailable.clone();
        combined_failed.extend(delivery_failed.iter().cloned());
        let failed_count = unique_excluding(&combined_failed, &[&sent, &actually_queued]).len() as i32;

        if let Err(e) = persist_terminal_results(
            &self.db,
            &task_id,
            &offline,
            &delivery_failed,
            &unavailable,
            finished,
        ) {
            outcome.note = NOTE_PERSIST_ERROR.to_string();
            outcome.sent = sent.len() as i32;
            outcome.queued = actually_queued.len() as i32;
            outcome.failed = failed_count;
            outcome.delivered = true;
            return Err((outcome, e));
        }

        outcome.sent = sent.len() as i32;
        outcome.queued = actually_queued.len() as i32;
        outcome.failed = failed_count;
        outcome.delivered = !sent.is_empty() || !actually_queued.is_empty();
        Ok(outcome)
    }
}

fn apply_run(run: &mut ScheduledExecRun, outcome: &DispatchOutcome) {
    if !outcome.status.is_empty() {
        run.status = outcome.status.clone();
    }
    run.note = outcome.note.clone();
    run.sent = outcome.sent;
    run.queued = outcome.queued;
    run.offline = outcome.offline;
    run.failed = outcome.failed;
}

pub fn persist_terminal_results(
    db: &DbCore,
    task_id: &str,
    offline: &[String],
    delivery_failed: &[String],
    unavailable: &[String],
    finished_at: DateTime<Utc>,
) -> Result<(), String> {
    let mut first_err: Option<String> = None;
    for (ids, msg) in [
        (offline, "Client offline!"),
        (delivery_failed, "delivery failed"),
        (unavailable, "remote control unavailable"),
    ] {
        if ids.is_empty() {
            continue;
        }
        if let Err(e) = tasks::save_task_results(db, task_id, ids, msg, -1, finished_at) {
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

pub fn cancel_task_clients(
    db: &DbCore,
    task_id: &str,
    clients: &[String],
    result: &str,
) -> Result<(), String> {
    let mut errs = Vec::new();
    for uuid in clients {
        if uuid.is_empty() {
            continue;
        }
        if let Err(e) = tasks::cancel_undelivered_task_result(db, task_id, uuid, result) {
            errs.push(e);
        }
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join("; "))
    }
}

fn classify_targets(
    uuids: &[String],
    known: &HashMap<String, Client>,
    hub: &AgentHub,
) -> (Vec<String>, Vec<String>, Vec<String>, Vec<String>) {
    let mut live = Vec::new();
    let mut queued = Vec::new();
    let mut offline = Vec::new();
    let mut unavailable = Vec::new();
    for uuid in uuids {
        let Some(client) = known.get(uuid) else {
            unavailable.push(uuid.clone());
            continue;
        };
        if agent_remote_allowed(client).is_err() {
            unavailable.push(uuid.clone());
            continue;
        }
        if hub.get_connected_client(uuid).is_some() {
            live.push(uuid.clone());
        } else if hub.is_present(uuid) {
            queued.push(uuid.clone());
        } else {
            offline.push(uuid.clone());
        }
    }
    (live, queued, offline, unavailable)
}

fn unique_trimmed_uuids(values: &[String]) -> Vec<String> {
    let mut seen = HashSet::with_capacity(values.len());
    let mut out = Vec::with_capacity(values.len());
    for v in values {
        let t = v.trim();
        if t.is_empty() || !seen.insert(t.to_string()) {
            continue;
        }
        out.push(t.to_string());
    }
    out
}

pub fn unique_excluding(values: &[String], exclude: &[&[String]]) -> Vec<String> {
    let mut skip: HashSet<&str> = HashSet::new();
    for grp in exclude {
        for v in *grp {
            skip.insert(v.as_str());
        }
    }
    let mut seen: HashSet<&str> = HashSet::new();
    let mut out = Vec::with_capacity(values.len());
    for v in values {
        if skip.contains(v.as_str()) || !seen.insert(v.as_str()) {
            continue;
        }
        out.push(v.clone());
    }
    out
}
