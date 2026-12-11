use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::database::auditlog;
use crate::database::clipboard;
use crate::database::dbcore::DbCore;
use crate::database::models::{
    Client, Clipboard, ScheduledExec, ScheduledExecRun, TaskResult,
    SCHEDULED_EXEC_REASON_REMOTE_OFF, SCHEDULED_EXEC_REASON_SECURITY,
};
use crate::database::tasks::{
    self, ERR_RECORD_NOT_FOUND, ERR_SCHEDULED_EXEC_ORDER,
};
use crate::protocol::v2;
use crate::rpc::{
    ContextMeta, JsonRpcError, JsonRpcRequest, PrincipalType, INTERNAL_ERROR, INVALID_PARAMS,
    NOT_FOUND, PERMISSION_DENIED, ROLE_ADMIN,
};
use crate::utils::{execschedule, log, random};
use crate::web::agent::{self, RemovedV2Event};
use crate::web::jsonrpc::deny_api_key;
use crate::web::remote::{agent_remote_allowed, remote_management_enabled};
use crate::web::remotectl::RemoteCtlError;
use crate::web::scheduledexec::{
    cancel_task_clients, persist_terminal_results, unique_excluding, ScheduledExecService,
    ERR_NOT_FOUND, ERR_REMOTE_DISABLED,
};
use crate::web::state::AppState;

const MAX_EXEC_COMMAND_BYTES: usize = 64 << 10;

pub fn register_s4_methods(state: &Arc<AppState>) {
    let rpc = &state.rpc;

    // Clipboard (6)
    reg(rpc, state, "getClipboard", "Get a clipboard entry by id", |st, _m, req| {
        handle_get_clipboard(st, req)
    });
    reg(rpc, state, "listClipboard", "List clipboard entries", |st, _m, _req| {
        handle_list_clipboard(st)
    });
    reg(rpc, state, "createClipboard", "Create a clipboard entry", |st, m, req| {
        handle_create_clipboard(st, m, req)
    });
    reg(rpc, state, "updateClipboard", "Update a clipboard entry", |st, m, req| {
        handle_update_clipboard(st, m, req)
    });
    reg(rpc, state, "deleteClipboard", "Delete a clipboard entry", |st, m, req| {
        handle_delete_clipboard(st, m, req)
    });
    reg(
        rpc,
        state,
        "batchDeleteClipboard",
        "Batch delete clipboard entries",
        |st, m, req| handle_batch_delete_clipboard(st, m, req),
    );

    // Remote Exec & Tasks (6)
    reg(rpc, state, "exec", "Execute a command on clients", |st, m, req| {
        handle_admin_exec(st, m, req)
    });
    reg(rpc, state, "getTasks", "List all exec tasks with results", |st, m, _req| {
        handle_get_tasks(st, m)
    });
    reg(rpc, state, "getTaskById", "Get an exec task by task_id", |st, m, req| {
        handle_get_task_by_id(st, m, req)
    });
    reg(
        rpc,
        state,
        "getTasksByClientId",
        "List tasks assigned to a client",
        |st, m, req| handle_get_tasks_by_client_id(st, m, req),
    );
    reg(
        rpc,
        state,
        "getSpecificTaskResult",
        "Get a task result for a client",
        |st, m, req| handle_get_specific_task_result(st, m, req),
    );
    reg(
        rpc,
        state,
        "getTaskResultsByTaskId",
        "List results of a task",
        |st, m, req| handle_get_task_results_by_task_id(st, m, req),
    );

    // Scheduled Exec (8)
    reg(
        rpc,
        state,
        "listScheduledExec",
        "List scheduled remote commands",
        |st, m, _req| handle_list_scheduled_exec(st, m),
    );
    reg(
        rpc,
        state,
        "createScheduledExec",
        "Create a scheduled remote command",
        |st, m, req| handle_create_scheduled_exec(st, m, req),
    );
    reg(
        rpc,
        state,
        "updateScheduledExec",
        "Update a scheduled remote command",
        |st, m, req| handle_update_scheduled_exec(st, m, req),
    );
    reg(
        rpc,
        state,
        "deleteScheduledExec",
        "Delete a scheduled remote command",
        |st, m, req| handle_delete_scheduled_exec(st, m, req),
    );
    reg(
        rpc,
        state,
        "setScheduledExecEnabled",
        "Enable or disable a scheduled remote command",
        |st, m, req| handle_set_scheduled_exec_enabled(st, m, req),
    );
    reg(
        rpc,
        state,
        "runScheduledExec",
        "Run a scheduled remote command now",
        |st, m, req| handle_run_scheduled_exec(st, m, req),
    );
    reg(
        rpc,
        state,
        "listScheduledExecRuns",
        "List runs of a scheduled remote command",
        |st, m, req| handle_list_scheduled_exec_runs(st, m, req),
    );
    reg(
        rpc,
        state,
        "reorderScheduledExec",
        "Reorder scheduled remote commands",
        |st, m, req| handle_reorder_scheduled_exec(st, m, req),
    );
}

fn reg<F>(
    rpc: &crate::rpc::RpcRegistry,
    state: &Arc<AppState>,
    name: &str,
    summary: &str,
    f: F,
) where
    F: Fn(&Arc<AppState>, &ContextMeta, &JsonRpcRequest) -> Result<Value, JsonRpcError>
        + Send
        + Sync
        + 'static,
{
    let st = Arc::clone(state);
    let f = Arc::new(f);
    let _ = rpc.register_group(
        ROLE_ADMIN,
        name,
        Arc::new(move |meta, req| {
            let st = Arc::clone(&st);
            let f = Arc::clone(&f);
            Box::pin(async move { f(&st, &meta, &req) })
        }),
        summary,
    );
}

pub fn cancel_undelivered_remote_exec(db: &DbCore, removed: &[RemovedV2Event]) -> Result<(), String> {
    let mut errs = Vec::new();
    for item in removed {
        if item.event.method != v2::METHOD_AGENT_EXEC || item.event.handed_off {
            continue;
        }
        let task_id = agent::exec_task_id(&item.event);
        if task_id.is_empty() {
            continue;
        }
        if let Err(e) = tasks::cancel_undelivered_task_result(
            db,
            &task_id,
            &item.uuid,
            v2::REMOTE_MANAGEMENT_CLOSED_TASK_RESULT,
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

// ============================================================================
// Clipboard handlers
// ============================================================================

fn parse_id_value(v: Option<&Value>) -> Option<i64> {
    let val = v?;
    if let Some(s) = val.as_str() {
        s.trim().parse::<i64>().ok()
    } else if let Some(n) = val.as_i64() {
        Some(n)
    } else if let Some(f) = val.as_f64() {
        if f.is_finite() && f.fract() == 0.0 {
            Some(f as i64)
        } else {
            None
        }
    } else {
        None
    }
}

fn clipboard_audit_name(name: &str, id: i64) -> String {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        format!("#{id}")
    } else {
        trimmed.to_string()
    }
}

fn handle_get_clipboard(
    state: &Arc<AppState>,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let id = parse_id_value(req.params.as_ref().and_then(|p| p.get("id")))
        .ok_or_else(|| JsonRpcError::new(INVALID_PARAMS, "Invalid ID", None))?;
    let cb = clipboard::get_clipboard_by_id(&state.db, id).map_err(|e| {
        JsonRpcError::new(INTERNAL_ERROR, format!("Failed to get clipboard: {e}"), None)
    })?;
    Ok(serde_json::to_value(cb).unwrap_or(Value::Null))
}

fn handle_list_clipboard(state: &Arc<AppState>) -> Result<Value, JsonRpcError> {
    let list = clipboard::list_clipboard(&state.db).map_err(|e| {
        JsonRpcError::new(
            INTERNAL_ERROR,
            format!("Failed to list clipboard: {e}"),
            None,
        )
    })?;
    Ok(serde_json::to_value(list).unwrap_or_else(|_| json!([])))
}

fn handle_create_clipboard(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let mut cb: Clipboard = match &req.params {
        Some(v) => serde_json::from_value(v.clone()).map_err(|e| {
            JsonRpcError::new(INVALID_PARAMS, format!("Invalid request: {e}"), None)
        })?,
        None => serde_json::from_value(json!({})).map_err(|e| {
            JsonRpcError::new(INVALID_PARAMS, format!("Invalid request: {e}"), None)
        })?,
    };
    clipboard::create_clipboard(&state.db, &mut cb).map_err(|e| {
        JsonRpcError::new(
            INTERNAL_ERROR,
            format!("Failed to create clipboard: {e}"),
            None,
        )
    })?;
    let audit_name = clipboard_audit_name(&cb.name, cb.id);
    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "info",
        "audit.clipboard_create",
        &[("name", &audit_name)],
    );
    Ok(serde_json::to_value(cb).unwrap_or(Value::Null))
}

fn handle_update_clipboard(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let mut fields: Map<String, Value> = match &req.params {
        Some(Value::Object(m)) => m.clone(),
        _ => {
            return Err(JsonRpcError::new(
                INVALID_PARAMS,
                "Invalid request: expected object",
                None,
            ));
        }
    };
    let id = parse_id_value(fields.get("id"))
        .ok_or_else(|| JsonRpcError::new(INVALID_PARAMS, "Invalid ID", None))?;
    fields.remove("id");
    fields.remove("created_at");

    let mut name = fields
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if name.is_empty() {
        if let Ok(existing) = clipboard::get_clipboard_by_id(&state.db, id) {
            name = existing.name;
        }
    }
    clipboard::update_clipboard_fields(&state.db, id, &fields).map_err(|e| {
        JsonRpcError::new(
            INTERNAL_ERROR,
            format!("Failed to update clipboard: {e}"),
            None,
        )
    })?;
    let audit_name = clipboard_audit_name(&name, id);
    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "info",
        "audit.clipboard_update",
        &[("name", &audit_name)],
    );
    Ok(Value::Null)
}

fn handle_delete_clipboard(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let id = parse_id_value(req.params.as_ref().and_then(|p| p.get("id")))
        .ok_or_else(|| JsonRpcError::new(INVALID_PARAMS, "Invalid ID", None))?;
    let name = clipboard::get_clipboard_by_id(&state.db, id)
        .map(|c| c.name)
        .unwrap_or_default();
    clipboard::delete_clipboard(&state.db, id).map_err(|e| {
        JsonRpcError::new(
            INTERNAL_ERROR,
            format!("Failed to delete clipboard: {e}"),
            None,
        )
    })?;
    let audit_name = clipboard_audit_name(&name, id);
    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "warn",
        "audit.clipboard_delete",
        &[("name", &audit_name)],
    );
    Ok(Value::Null)
}

fn handle_batch_delete_clipboard(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    #[derive(Deserialize, Default)]
    struct Params {
        #[serde(default)]
        ids: Vec<i64>,
    }
    let params: Params = req
        .params
        .as_ref()
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    if params.ids.is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "IDs cannot be empty",
            None,
        ));
    }
    clipboard::delete_clipboard_batch(&state.db, &params.ids).map_err(|e| {
        JsonRpcError::new(
            INTERNAL_ERROR,
            format!("Failed to batch delete clipboard: {e}"),
            None,
        )
    })?;
    let count_str = params.ids.len().to_string();
    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "warn",
        "audit.clipboard_batch_delete",
        &[("count", &count_str)],
    );
    Ok(Value::Null)
}

// ============================================================================
// Remote Exec & Task Query handlers
// ============================================================================

fn project_task_results(results: &[TaskResult]) -> Vec<Value> {
    results
        .iter()
        .map(|r| {
            json!({
                "client": r.client,
                "result": r.result,
                "exit_code": r.exit_code,
                "finished_at": r.finished_at,
                "created_at": r.created_at,
            })
        })
        .collect()
}

fn unique_uuids(values: &[String]) -> Vec<String> {
    let mut seen = HashSet::with_capacity(values.len());
    let mut out = Vec::with_capacity(values.len());
    for v in values {
        if v.is_empty() || !seen.insert(v.as_str()) {
            continue;
        }
        out.push(v.clone());
    }
    out
}

fn handle_admin_exec(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let principal = &meta.principal;
    if principal.is_api_key || principal.kind == PrincipalType::ApiKey {
        return Err(JsonRpcError::new(
            PERMISSION_DENIED,
            RemoteCtlError::ApiKeyForbidden.to_string(),
            None,
        ));
    }
    if principal.kind != PrincipalType::User || meta.session_token.is_empty() {
        return Err(JsonRpcError::new(
            PERMISSION_DENIED,
            "Remote execution requires an administrator session",
            None,
        ));
    }
    if !remote_management_enabled(&state.config) {
        return Err(JsonRpcError::new(
            PERMISSION_DENIED,
            ERR_REMOTE_DISABLED,
            None,
        ));
    }

    #[derive(Deserialize, Default)]
    struct ExecBody {
        #[serde(default)]
        command: String,
        #[serde(default)]
        clients: Vec<String>,
        #[serde(default)]
        grant: String,
        #[serde(default)]
        page_id: String,
    }
    let params: ExecBody = req
        .params
        .as_ref()
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();

    if params.command.trim().is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "Command cannot be empty",
            None,
        ));
    }
    if params.command.len() > MAX_EXEC_COMMAND_BYTES {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "Command is too long",
            None,
        ));
    }
    if params.clients.is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "clients is required",
            None,
        ));
    }

    let (expires, epoch) = state
        .remotectl
        .take_exec_grant(
            &params.grant,
            &principal.user_uuid,
            &meta.session_token,
            &params.page_id,
        )
        .map_err(|e| JsonRpcError::new(PERMISSION_DENIED, e.to_string(), None))?;

    let uuids = unique_uuids(&params.clients);
    let known_list = state
        .clients
        .get_client_basic_info_by_uuids(&uuids)
        .map_err(|e| {
            JsonRpcError::new(INTERNAL_ERROR, format!("Failed to load clients: {e}"), None)
        })?;
    let known: HashMap<String, Client> = known_list
        .into_iter()
        .map(|c| (c.uuid.clone(), c))
        .collect();

    let mut live = Vec::new();
    let mut queued = Vec::new();
    let mut offline = Vec::new();
    let mut unavailable = Vec::new();
    for uuid in &uuids {
        let Some(client) = known.get(uuid) else {
            unavailable.push(uuid.clone());
            continue;
        };
        if agent_remote_allowed(client).is_err() {
            unavailable.push(uuid.clone());
            continue;
        }
        if state.agent_hub.get_connected_client(uuid).is_some() {
            live.push(uuid.clone());
        } else if state.agent_hub.is_present(uuid) {
            queued.push(uuid.clone());
        } else {
            offline.push(uuid.clone());
        }
    }

    if live.is_empty() && queued.is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "No clients connected",
            None,
        ));
    }

    let task_id = random::generate_random_string(16);
    let mut task_clients =
        Vec::with_capacity(live.len() + queued.len() + offline.len() + unavailable.len());
    task_clients.extend(live.iter().cloned());
    task_clients.extend(queued.iter().cloned());
    task_clients.extend(offline.iter().cloned());
    task_clients.extend(unavailable.iter().cloned());

    tasks::create_task(&state.db, &task_id, &task_clients, &params.command).map_err(|e| {
        JsonRpcError::new(INTERNAL_ERROR, format!("Failed to create task: {e}"), None)
    })?;

    let payload = v2::ExecParams {
        task_id: task_id.clone(),
        command: params.command.clone(),
    };
    let mut targets = Vec::with_capacity(live.len() + queued.len());
    targets.extend(live);
    targets.extend(queued);

    let mut actually_sent = Vec::new();
    let mut actually_queued = Vec::new();
    let mut delivery_failed = Vec::new();

    let delivered = state.agent_hub.guard_remote_delivery(
        || remote_management_enabled(&state.config),
        || {
            for uuid in &targets {
                let blocked = state.metrics.entity_writes_blocked(uuid);
                let (q_ok, notified) =
                    state.agent_hub.dispatch_v2_exec_event(uuid, &payload, blocked);
                if !q_ok {
                    delivery_failed.push(uuid.clone());
                } else if notified {
                    actually_sent.push(uuid.clone());
                } else {
                    actually_queued.push(uuid.clone());
                }
            }
        },
    );

    if !delivered {
        if let Err(e) = cancel_task_clients(
            &state.db,
            &task_id,
            &task_clients,
            v2::REMOTE_MANAGEMENT_CLOSED_TASK_RESULT,
        ) {
            return Err(JsonRpcError::new(
                INTERNAL_ERROR,
                format!("远程管理已关闭，但未能写入已取消任务结果: {e}"),
                None,
            ));
        }
        return Err(JsonRpcError::new(
            PERMISSION_DENIED,
            ERR_REMOTE_DISABLED,
            None,
        ));
    }

    let finished_at = Utc::now();
    let mut combined_failed = unavailable.clone();
    combined_failed.extend(delivery_failed.iter().cloned());
    let failed_clients = unique_excluding(&combined_failed, &[&actually_sent, &actually_queued]);

    let mut result = json!({
        "task_id": task_id,
        "clients": actually_sent,
        "queued_clients": actually_queued,
        "offline_clients": offline,
        "failed_clients": failed_clients,
    });

    if let Err(e) = persist_terminal_results(
        &state.db,
        &task_id,
        &offline,
        &delivery_failed,
        &unavailable,
        finished_at,
    ) {
        log::error(
            "rpc",
            &format!("failed to persist terminal exec results for task {task_id}: {e}"),
        );
        result["persist_error"] = Value::String(e);
    }

    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "warn",
        "audit.terminal_task",
        &[("id", &task_id)],
    );

    if let Ok((next_grant, next_expires)) = state.remotectl.rotate_exec_grant(
        &principal.user_uuid,
        &meta.session_token,
        &params.page_id,
        expires,
        epoch,
    ) {
        result["next_grant"] = Value::String(next_grant);
        result["expires_at"] = serde_json::to_value(next_expires).unwrap_or(Value::Null);
    }

    Ok(result)
}

fn handle_get_tasks(state: &Arc<AppState>, meta: &ContextMeta) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let db_tasks = tasks::get_all_tasks(&state.db).map_err(|e| {
        JsonRpcError::new(INTERNAL_ERROR, format!("Failed to retrieve tasks: {e}"), None)
    })?;
    let mut out = Vec::with_capacity(db_tasks.len());
    for t in db_tasks {
        let results = tasks::get_task_results_by_task_id(&state.db, &t.task_id).map_err(|e| {
            JsonRpcError::new(
                INTERNAL_ERROR,
                format!("Failed to retrieve task results: {e}"),
                None,
            )
        })?;
        out.push(json!({
            "task_id": t.task_id,
            "clients": t.clients,
            "command": t.command,
            "results": project_task_results(&results),
        }));
    }
    Ok(Value::Array(out))
}

fn handle_get_task_by_id(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let task_id = req.get_param_str("task_id").unwrap_or_default();
    if task_id.is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "Task ID is required",
            None,
        ));
    }
    let task = tasks::get_task_by_task_id(&state.db, &task_id)
        .map_err(|e| {
            JsonRpcError::new(INTERNAL_ERROR, format!("Failed to retrieve task: {e}"), None)
        })?
        .ok_or_else(|| JsonRpcError::new(NOT_FOUND, "Task not found", None))?;
    let results = tasks::get_task_results_by_task_id(&state.db, &task_id).map_err(|e| {
        JsonRpcError::new(
            INTERNAL_ERROR,
            format!("Failed to retrieve task results: {e}"),
            None,
        )
    })?;
    Ok(json!({
        "task_id": task.task_id,
        "clients": task.clients,
        "command": task.command,
        "results": project_task_results(&results),
    }))
}

fn handle_get_tasks_by_client_id(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let uuid = req.get_param_str("uuid").unwrap_or_default();
    if uuid.is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "Client ID is required",
            None,
        ));
    }
    let list = tasks::get_tasks_by_client_id(&state.db, &uuid).map_err(|e| {
        JsonRpcError::new(INTERNAL_ERROR, format!("Failed to retrieve tasks: {e}"), None)
    })?;
    if list.is_empty() {
        return Err(JsonRpcError::new(
            NOT_FOUND,
            "No tasks found for this client",
            None,
        ));
    }
    Ok(serde_json::to_value(list).unwrap_or_else(|_| json!([])))
}

fn handle_get_specific_task_result(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let task_id = req.get_param_str("task_id").unwrap_or_default();
    let uuid = req.get_param_str("uuid").unwrap_or_default();
    if task_id.is_empty() || uuid.is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "Task ID and Client ID are required",
            None,
        ));
    }
    let result = tasks::get_specific_task_result(&state.db, &task_id, &uuid)
        .map_err(|e| {
            JsonRpcError::new(
                INTERNAL_ERROR,
                format!("Failed to retrieve task result: {e}"),
                None,
            )
        })?
        .ok_or_else(|| {
            JsonRpcError::new(
                NOT_FOUND,
                "No result found for this task and client",
                None,
            )
        })?;
    Ok(serde_json::to_value(result).unwrap_or(Value::Null))
}

fn handle_get_task_results_by_task_id(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let task_id = req.get_param_str("task_id").unwrap_or_default();
    if task_id.is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "Task ID is required",
            None,
        ));
    }
    let raw_clients = req.get_param_str("clients").unwrap_or_default();
    let filter_clients: Vec<String> = raw_clients
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    let results = if filter_clients.is_empty() {
        tasks::get_task_results_by_task_id(&state.db, &task_id)
    } else {
        tasks::get_task_results_by_task_id_and_clients(&state.db, &task_id, &filter_clients)
    }
    .map_err(|e| {
        JsonRpcError::new(
            INTERNAL_ERROR,
            format!("Failed to retrieve task results: {e}"),
            None,
        )
    })?;
    if results.is_empty() && filter_clients.is_empty() {
        return Err(JsonRpcError::new(
            NOT_FOUND,
            "No results found for this task",
            None,
        ));
    }
    Ok(serde_json::to_value(results).unwrap_or_else(|_| json!([])))
}

// ============================================================================
// Scheduled Exec handlers
// ============================================================================

#[derive(Deserialize, Default)]
struct ScheduledExecBody {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    command: String,
    #[serde(default)]
    clients: Vec<String>,
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    interval_minutes: i32,
    #[serde(default)]
    time_of_day: String,
    #[serde(default)]
    weekday: i32,
    #[serde(default)]
    weekdays: Option<Vec<i32>>,
    #[serde(default)]
    month_day: i32,
    #[serde(default)]
    grant: String,
    #[serde(default)]
    page_id: String,
}

#[derive(Serialize)]
struct ScheduledExecDto {
    id: String,
    name: String,
    command: String,
    clients: Vec<String>,
    enabled: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    disabled_reason: String,
    kind: String,
    interval_minutes: i32,
    time_of_day: String,
    weekday: i32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    weekdays: Vec<i32>,
    #[serde(skip_serializing_if = "is_zero_i32")]
    month_day: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_run_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_run_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_run: Option<ScheduledExecRunDto>,
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

#[derive(Serialize)]
struct ScheduledExecRunDto {
    id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    task_id: String,
    status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    note: String,
    sent: i32,
    queued: i32,
    offline: i32,
    failed: i32,
    started_at: DateTime<Utc>,
}

fn dto_from_run(run: &ScheduledExecRun) -> ScheduledExecRunDto {
    ScheduledExecRunDto {
        id: run.id.clone(),
        task_id: run.task_id.clone(),
        status: run.status.clone(),
        note: run.note.clone(),
        sent: run.sent,
        queued: run.queued,
        offline: run.offline,
        failed: run.failed,
        started_at: run.started_at,
    }
}

fn dto_from_schedule(row: &ScheduledExec, last: Option<&ScheduledExecRun>) -> ScheduledExecDto {
    let weekdays = match execschedule::parse_weekdays(&row.weekdays) {
        Some(d) if !d.is_empty() => d,
        _ if row.kind == execschedule::KIND_WEEKLY => vec![row.weekday],
        _ => Vec::new(),
    };
    ScheduledExecDto {
        id: row.id.clone(),
        name: row.name.clone(),
        command: row.command.clone(),
        clients: row.clients.clone(),
        enabled: row.enabled,
        disabled_reason: row.disabled_reason.clone(),
        kind: row.kind.clone(),
        interval_minutes: row.interval_minutes,
        time_of_day: row.time_of_day.clone(),
        weekday: row.weekday,
        weekdays,
        month_day: row.month_day,
        last_run_at: row.last_run_at,
        next_run_at: row.next_run_at,
        last_run: last.map(dto_from_run),
    }
}

pub(crate) fn require_scheduled_exec_actor(
    state: &AppState,
    meta: &ContextMeta,
) -> Result<String, JsonRpcError> {
    deny_api_key(meta)?;
    let principal = &meta.principal;
    if principal.kind != PrincipalType::User || meta.session_token.is_empty() {
        return Err(JsonRpcError::new(
            PERMISSION_DENIED,
            "Remote execution requires an administrator session",
            None,
        ));
    }
    if !remote_management_enabled(&state.config) {
        return Err(JsonRpcError::new(
            PERMISSION_DENIED,
            ERR_REMOTE_DISABLED,
            None,
        ));
    }
    Ok(principal.user_uuid.clone())
}

fn build_scheduled_exec(
    state: &AppState,
    id: &str,
    owner: &str,
    params: &ScheduledExecBody,
) -> Result<ScheduledExec, JsonRpcError> {
    let name = execschedule::validate_name(&params.name)
        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
    execschedule::validate_command(&params.command)
        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
    let spec = execschedule::normalize(execschedule::Spec {
        kind: params.kind.clone(),
        interval_minutes: params.interval_minutes,
        time_of_day: params.time_of_day.clone(),
        weekday: params.weekday,
        weekdays: params.weekdays.clone(),
        month_day: params.month_day,
    })
    .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;

    let client_ids = require_scheduled_exec_clients(state, &params.clients)?;
    let next = execschedule::next(spec.clone(), Utc::now(), execschedule::beijing_offset())
        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
    let now = Utc::now();
    let weekdays_str = spec
        .weekdays
        .as_deref()
        .map(execschedule::format_weekdays)
        .unwrap_or_default();

    Ok(ScheduledExec {
        id: id.to_string(),
        name,
        command: params.command.clone(),
        clients: client_ids,
        owner_user_uuid: owner.to_string(),
        enabled: params.enabled,
        disabled_reason: String::new(),
        kind: spec.kind,
        interval_minutes: spec.interval_minutes,
        time_of_day: spec.time_of_day,
        weekday: spec.weekday,
        weekdays: weekdays_str,
        month_day: spec.month_day,
        last_run_at: None,
        next_run_at: Some(next),
        sort_order: 0,
        created_at: now,
        updated_at: now,
    })
}

fn require_scheduled_exec_clients(
    state: &AppState,
    values: &[String],
) -> Result<Vec<String>, JsonRpcError> {
    let ids = unique_uuids(values);
    if ids.is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "clients is required",
            None,
        ));
    }
    if ids.len() > execschedule::MAX_CLIENTS {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "too many scheduled task clients",
            None,
        ));
    }
    let known = state
        .clients
        .get_client_basic_info_by_uuids(&ids)
        .map_err(|e| {
            JsonRpcError::new(INTERNAL_ERROR, format!("Failed to load clients: {e}"), None)
        })?;
    let set: HashSet<&str> = known.iter().map(|c| c.uuid.as_str()).collect();
    for id in &ids {
        if !set.contains(id.as_str()) {
            return Err(JsonRpcError::new(
                INVALID_PARAMS,
                "unknown scheduled task client",
                None,
            ));
        }
    }
    Ok(ids)
}

fn commit_scheduled_exec<F>(
    state: &AppState,
    user_uuid: &str,
    epoch: u64,
    write: F,
) -> Result<(), JsonRpcError>
where
    F: FnOnce(&mut HashMap<String, u64>) -> Result<String, JsonRpcError>,
{
    let mut stopped = String::new();
    let res: Result<(), JsonRpcError> = state.scheduled_exec.with_mutation(|stop_gen| {
        if state.accounts.user_security_epoch(user_uuid) != epoch {
            return Err(JsonRpcError::new(
                PERMISSION_DENIED,
                "账户安全状态已变化",
                None,
            ));
        }
        if !remote_management_enabled(&state.config) {
            return Err(JsonRpcError::new(
                PERMISSION_DENIED,
                ERR_REMOTE_DISABLED,
                None,
            ));
        }
        let id = write(stop_gen)?;
        if state.accounts.user_security_epoch(user_uuid) != epoch {
            if !id.is_empty() {
                tasks::set_scheduled_exec_enabled(
                    &state.db,
                    &id,
                    false,
                    SCHEDULED_EXEC_REASON_SECURITY,
                    "",
                    None,
                )
                .map_err(|e| {
                    JsonRpcError::new(
                        INTERNAL_ERROR,
                        format!("Failed to update scheduled task: {e}"),
                        None,
                    )
                })?;
                ScheduledExecService::note_stopped(stop_gen, &id);
                stopped = id;
            }
            return Err(JsonRpcError::new(
                PERMISSION_DENIED,
                "账户安全状态已变化",
                None,
            ));
        }
        if !remote_management_enabled(&state.config) {
            if !id.is_empty() {
                tasks::set_scheduled_exec_enabled(
                    &state.db,
                    &id,
                    false,
                    SCHEDULED_EXEC_REASON_REMOTE_OFF,
                    "",
                    None,
                )
                .map_err(|e| {
                    JsonRpcError::new(
                        INTERNAL_ERROR,
                        format!("Failed to update scheduled task: {e}"),
                        None,
                    )
                })?;
                ScheduledExecService::note_stopped(stop_gen, &id);
                stopped = id;
            }
            return Err(JsonRpcError::new(
                PERMISSION_DENIED,
                ERR_REMOTE_DISABLED,
                None,
            ));
        }
        Ok(())
    });

    if !stopped.is_empty() {
        if let Err(e) = state.scheduled_exec.cancel_pending_delivery(&[stopped]) {
            return Err(JsonRpcError::new(
                INTERNAL_ERROR,
                format!("定时任务已停用，但未能取消未投递的命令: {e}"),
                None,
            ));
        }
    }
    res
}

pub(crate) fn attach_rotated_grant(
    state: &AppState,
    user_uuid: &str,
    session_token: &str,
    page_id: &str,
    expires: DateTime<Utc>,
    epoch: u64,
    mut payload: Map<String, Value>,
) -> Value {
    if let Ok((next, next_exp)) =
        state
            .remotectl
            .rotate_exec_grant(user_uuid, session_token, page_id, expires, epoch)
    {
        payload.insert("next_grant".to_string(), Value::String(next));
        payload.insert(
            "expires_at".to_string(),
            serde_json::to_value(next_exp).unwrap_or(Value::Null),
        );
    }
    Value::Object(payload)
}

fn handle_list_scheduled_exec(
    state: &Arc<AppState>,
    meta: &ContextMeta,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let rows = tasks::list_scheduled_execs(&state.db).map_err(|e| {
        JsonRpcError::new(
            INTERNAL_ERROR,
            format!("Failed to list scheduled tasks: {e}"),
            None,
        )
    })?;
    let ids: Vec<String> = rows.iter().map(|r| r.id.clone()).collect();
    let latest = tasks::latest_scheduled_exec_runs(&state.db, &ids).map_err(|e| {
        JsonRpcError::new(
            INTERNAL_ERROR,
            format!("Failed to list scheduled tasks: {e}"),
            None,
        )
    })?;
    let out: Vec<ScheduledExecDto> = rows
        .iter()
        .map(|row| dto_from_schedule(row, latest.get(&row.id)))
        .collect();
    Ok(json!({ "schedules": out }))
}

fn handle_reorder_scheduled_exec(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    #[derive(Deserialize)]
    struct Params {
        ids: Vec<String>,
    }
    let params: Params = match &req.params {
        Some(v) => serde_json::from_value(v.clone()).map_err(|e| {
            JsonRpcError::new(
                INVALID_PARAMS,
                format!("Invalid or missing request body: {e}"),
                None,
            )
        })?,
        None => {
            return Err(JsonRpcError::new(
                INVALID_PARAMS,
                "Invalid or missing request body",
                None,
            ));
        }
    };
    let res = state
        .scheduled_exec
        .with_mutation(|_| tasks::reorder_scheduled_execs(&state.db, &params.ids));
    if let Err(e) = res {
        if e == ERR_SCHEDULED_EXEC_ORDER {
            return Err(JsonRpcError::new(INVALID_PARAMS, e, None));
        }
        return Err(JsonRpcError::new(
            INTERNAL_ERROR,
            format!("Failed to reorder scheduled tasks: {e}"),
            None,
        ));
    }
    Ok(json!({ "ok": true }))
}

fn handle_create_scheduled_exec(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let user_uuid = require_scheduled_exec_actor(state, meta)?;
    let params: ScheduledExecBody = req
        .params
        .as_ref()
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    let mut row = build_scheduled_exec(state, "", &user_uuid, &params)?;
    let count = tasks::count_scheduled_execs(&state.db).map_err(|e| {
        JsonRpcError::new(
            INTERNAL_ERROR,
            format!("Failed to create scheduled task: {e}"),
            None,
        )
    })?;
    if count >= execschedule::MAX_SCHEDULES {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "too many scheduled tasks",
            None,
        ));
    }
    row.id = random::generate_random_string(16);
    if row.id.is_empty() {
        return Err(JsonRpcError::new(
            INTERNAL_ERROR,
            "Failed to create scheduled task",
            None,
        ));
    }

    let epoch = state.accounts.user_security_epoch(&user_uuid);
    let mut expires = Utc::now();
    let mut grant_epoch = 0u64;

    commit_scheduled_exec(state, &user_uuid, epoch, |_stop_gen| {
        let count = tasks::count_scheduled_execs(&state.db).map_err(|e| {
            JsonRpcError::new(
                INTERNAL_ERROR,
                format!("Failed to create scheduled task: {e}"),
                None,
            )
        })?;
        if count >= execschedule::MAX_SCHEDULES {
            return Err(JsonRpcError::new(
                INVALID_PARAMS,
                "too many scheduled tasks",
                None,
            ));
        }
        let (exp, ge) = state
            .remotectl
            .take_exec_grant(&params.grant, &user_uuid, &meta.session_token, &params.page_id)
            .map_err(|e| JsonRpcError::new(PERMISSION_DENIED, e.to_string(), None))?;
        expires = exp;
        grant_epoch = ge;
        tasks::create_scheduled_exec(&state.db, &mut row).map_err(|e| {
            JsonRpcError::new(
                INTERNAL_ERROR,
                format!("Failed to create scheduled task: {e}"),
                None,
            )
        })?;
        Ok(row.id.clone())
    })?;

    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "info",
        "audit.scheduled_exec_save",
        &[("name", &row.name)],
    );
    let mut map = Map::new();
    map.insert(
        "schedule".to_string(),
        serde_json::to_value(dto_from_schedule(&row, None)).unwrap_or(Value::Null),
    );
    Ok(attach_rotated_grant(
        state,
        &user_uuid,
        &meta.session_token,
        &params.page_id,
        expires,
        grant_epoch,
        map,
    ))
}

fn handle_update_scheduled_exec(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let user_uuid = require_scheduled_exec_actor(state, meta)?;
    let params: ScheduledExecBody = req
        .params
        .as_ref()
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    if params.id.is_empty() {
        return Err(JsonRpcError::new(NOT_FOUND, ERR_NOT_FOUND, None));
    }
    let current = tasks::get_scheduled_exec(&state.db, &params.id)
        .map_err(|e| {
            JsonRpcError::new(
                INTERNAL_ERROR,
                format!("Failed to update scheduled task: {e}"),
                None,
            )
        })?
        .ok_or_else(|| JsonRpcError::new(NOT_FOUND, ERR_NOT_FOUND, None))?;
    let mut row = build_scheduled_exec(state, &current.id, &user_uuid, &params)?;

    let epoch = state.accounts.user_security_epoch(&user_uuid);
    let mut expires = Utc::now();
    let mut grant_epoch = 0u64;

    commit_scheduled_exec(state, &user_uuid, epoch, |stop_gen| {
        let fresh = tasks::get_scheduled_exec(&state.db, &params.id)
            .map_err(|e| {
                JsonRpcError::new(
                    INTERNAL_ERROR,
                    format!("Failed to update scheduled task: {e}"),
                    None,
                )
            })?
            .ok_or_else(|| JsonRpcError::new(NOT_FOUND, ERR_NOT_FOUND, None))?;
        row.created_at = fresh.created_at;
        row.last_run_at = fresh.last_run_at;
        row.sort_order = fresh.sort_order;
        let (exp, ge) = state
            .remotectl
            .take_exec_grant(&params.grant, &user_uuid, &meta.session_token, &params.page_id)
            .map_err(|e| JsonRpcError::new(PERMISSION_DENIED, e.to_string(), None))?;
        expires = exp;
        grant_epoch = ge;
        tasks::save_scheduled_exec(&state.db, &row).map_err(|e| {
            JsonRpcError::new(
                INTERNAL_ERROR,
                format!("Failed to update scheduled task: {e}"),
                None,
            )
        })?;
        if !row.enabled {
            ScheduledExecService::note_stopped(stop_gen, &row.id);
        }
        Ok(row.id.clone())
    })?;

    if !row.enabled {
        if let Err(e) = state.scheduled_exec.cancel_pending_delivery(&[row.id.clone()]) {
            return Err(JsonRpcError::new(
                INTERNAL_ERROR,
                format!("定时任务已停用，但未能取消未投递的命令: {e}"),
                None,
            ));
        }
    }
    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "info",
        "audit.scheduled_exec_save",
        &[("name", &row.name)],
    );
    let mut map = Map::new();
    map.insert(
        "schedule".to_string(),
        serde_json::to_value(dto_from_schedule(&row, None)).unwrap_or(Value::Null),
    );
    Ok(attach_rotated_grant(
        state,
        &user_uuid,
        &meta.session_token,
        &params.page_id,
        expires,
        grant_epoch,
        map,
    ))
}

fn handle_delete_scheduled_exec(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let id = req.get_param_str("id").unwrap_or_default();
    let row = tasks::get_scheduled_exec(&state.db, &id)
        .map_err(|e| {
            JsonRpcError::new(
                INTERNAL_ERROR,
                format!("Failed to delete scheduled task: {e}"),
                None,
            )
        })?
        .ok_or_else(|| JsonRpcError::new(NOT_FOUND, ERR_NOT_FOUND, None))?;

    let task_ids: Vec<String> = state.scheduled_exec.with_mutation(|stop_gen| {
        let fresh = tasks::get_scheduled_exec(&state.db, &id).map_err(|e| {
            JsonRpcError::new(
                INTERNAL_ERROR,
                format!("Failed to delete scheduled task: {e}"),
                None,
            )
        })?;
        if fresh.is_none() {
            return Err(JsonRpcError::new(NOT_FOUND, ERR_NOT_FOUND, None));
        }
        let ids = tasks::delete_scheduled_exec(&state.db, &id).map_err(|e| {
            JsonRpcError::new(
                INTERNAL_ERROR,
                format!("Failed to delete scheduled task: {e}"),
                None,
            )
        })?;
        ScheduledExecService::note_stopped(stop_gen, &id);
        Ok(ids)
    })?;

    state.scheduled_exec.drop_queued_exec(&task_ids);
    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "warn",
        "audit.scheduled_exec_delete",
        &[("name", &row.name)],
    );
    Ok(json!({ "id": id }))
}

fn handle_set_scheduled_exec_enabled(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    #[derive(Deserialize, Default)]
    struct Params {
        #[serde(default)]
        id: String,
        #[serde(default)]
        enabled: bool,
        #[serde(default)]
        grant: String,
        #[serde(default)]
        page_id: String,
    }
    let params: Params = req
        .params
        .as_ref()
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();

    if !params.enabled {
        deny_api_key(meta)?;
        let row = tasks::get_scheduled_exec(&state.db, &params.id)
            .map_err(|e| {
                JsonRpcError::new(
                    INTERNAL_ERROR,
                    format!("Failed to update scheduled task: {e}"),
                    None,
                )
            })?
            .ok_or_else(|| JsonRpcError::new(NOT_FOUND, ERR_NOT_FOUND, None))?;
        let stop_res: Result<(), String> = state.scheduled_exec.with_mutation(|stop_gen| {
            tasks::set_scheduled_exec_enabled(&state.db, &params.id, false, "", "", None)?;
            ScheduledExecService::note_stopped(stop_gen, &params.id);
            Ok(())
        });
        if let Err(e) = stop_res {
            return Err(scheduled_exec_store_err(&e));
        }
        if let Err(e) = state
            .scheduled_exec
            .cancel_pending_delivery(&[params.id.clone()])
        {
            return Err(JsonRpcError::new(
                INTERNAL_ERROR,
                format!("定时任务已停用，但未能取消未投递的命令: {e}"),
                None,
            ));
        }
        auditlog::event_pairs(
            &state.db,
            &meta.remote_ip,
            &meta.user_uuid,
            "warn",
            "audit.scheduled_exec_stop",
            &[("name", &row.name)],
        );
        if let Ok(Some(updated)) = tasks::get_scheduled_exec(&state.db, &params.id) {
            return Ok(json!({ "schedule": dto_from_schedule(&updated, None) }));
        }
        return Ok(json!({ "id": params.id, "enabled": false }));
    }

    let user_uuid = require_scheduled_exec_actor(state, meta)?;
    let row = tasks::get_scheduled_exec(&state.db, &params.id)
        .map_err(|e| {
            JsonRpcError::new(
                INTERNAL_ERROR,
                format!("Failed to update scheduled task: {e}"),
                None,
            )
        })?
        .ok_or_else(|| JsonRpcError::new(NOT_FOUND, ERR_NOT_FOUND, None))?;
    let spec = execschedule::Spec {
        kind: row.kind.clone(),
        interval_minutes: row.interval_minutes,
        time_of_day: row.time_of_day.clone(),
        weekday: row.weekday,
        weekdays: execschedule::parse_weekdays(&row.weekdays),
        month_day: row.month_day,
    };
    let next = execschedule::next(spec, Utc::now(), execschedule::beijing_offset())
        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;

    let epoch = state.accounts.user_security_epoch(&user_uuid);
    let mut expires = Utc::now();
    let mut grant_epoch = 0u64;

    commit_scheduled_exec(state, &user_uuid, epoch, |_stop_gen| {
        let fresh = tasks::get_scheduled_exec(&state.db, &params.id)
            .map_err(|e| {
                JsonRpcError::new(
                    INTERNAL_ERROR,
                    format!("Failed to update scheduled task: {e}"),
                    None,
                )
            })?
            .ok_or_else(|| JsonRpcError::new(NOT_FOUND, ERR_NOT_FOUND, None))?;
        let _ = fresh;
        let (exp, ge) = state
            .remotectl
            .take_exec_grant(&params.grant, &user_uuid, &meta.session_token, &params.page_id)
            .map_err(|e| JsonRpcError::new(PERMISSION_DENIED, e.to_string(), None))?;
        expires = exp;
        grant_epoch = ge;
        tasks::set_scheduled_exec_enabled(
            &state.db,
            &params.id,
            true,
            "",
            &user_uuid,
            Some(next),
        )
        .map_err(|e| scheduled_exec_store_err(&e))?;
        Ok(params.id.clone())
    })?;

    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "info",
        "audit.scheduled_exec_save",
        &[("name", &row.name)],
    );
    let mut map = Map::new();
    if let Ok(Some(updated)) = tasks::get_scheduled_exec(&state.db, &params.id) {
        map.insert(
            "schedule".to_string(),
            serde_json::to_value(dto_from_schedule(&updated, None)).unwrap_or(Value::Null),
        );
    } else {
        map.insert("id".to_string(), Value::String(params.id));
        map.insert("enabled".to_string(), Value::Bool(true));
    }
    Ok(attach_rotated_grant(
        state,
        &user_uuid,
        &meta.session_token,
        &params.page_id,
        expires,
        grant_epoch,
        map,
    ))
}

fn handle_run_scheduled_exec(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let user_uuid = require_scheduled_exec_actor(state, meta)?;
    #[derive(Deserialize, Default)]
    struct Params {
        #[serde(default)]
        id: String,
        #[serde(default)]
        grant: String,
        #[serde(default)]
        page_id: String,
    }
    let params: Params = req
        .params
        .as_ref()
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    let _row = tasks::get_scheduled_exec(&state.db, &params.id)
        .map_err(|e| {
            JsonRpcError::new(
                INTERNAL_ERROR,
                format!("Failed to run scheduled task: {e}"),
                None,
            )
        })?
        .ok_or_else(|| JsonRpcError::new(NOT_FOUND, ERR_NOT_FOUND, None))?;

    let epoch = state.accounts.user_security_epoch(&user_uuid);
    let mut expires = Utc::now();
    let mut grant_epoch = 0u64;
    let mut captured = 0u64;
    let mut command = String::new();
    let mut client_ids = Vec::new();

    commit_scheduled_exec(state, &user_uuid, epoch, |stop_gen| {
        let fresh = tasks::get_scheduled_exec(&state.db, &params.id)
            .map_err(|e| {
                JsonRpcError::new(
                    INTERNAL_ERROR,
                    format!("Failed to run scheduled task: {e}"),
                    None,
                )
            })?
            .ok_or_else(|| JsonRpcError::new(NOT_FOUND, ERR_NOT_FOUND, None))?;
        let (exp, ge) = state
            .remotectl
            .take_exec_grant(&params.grant, &user_uuid, &meta.session_token, &params.page_id)
            .map_err(|e| JsonRpcError::new(PERMISSION_DENIED, e.to_string(), None))?;
        expires = exp;
        grant_epoch = ge;
        command = fresh.command;
        client_ids = fresh.clients;
        captured = ScheduledExecService::peek_stop_gen(stop_gen, &params.id);
        Ok(String::new())
    })?;

    let run = state
        .scheduled_exec
        .run_now(
            &params.id,
            &command,
            &client_ids,
            &meta.user_uuid,
            &meta.remote_ip,
            captured,
            || {
                if !state.scheduled_exec.run_still_current(&params.id, captured) {
                    return false;
                }
                if state.accounts.user_security_epoch(&user_uuid) != grant_epoch
                    || !remote_management_enabled(&state.config)
                {
                    return false;
                }
                matches!(tasks::get_scheduled_exec(&state.db, &params.id), Ok(Some(_)))
            },
        )
        .map_err(|e| {
            if e == ERR_NOT_FOUND {
                JsonRpcError::new(NOT_FOUND, e, None)
            } else if e == ERR_REMOTE_DISABLED {
                JsonRpcError::new(PERMISSION_DENIED, e, None)
            } else {
                JsonRpcError::new(
                    INTERNAL_ERROR,
                    format!("Failed to run scheduled task: {e}"),
                    None,
                )
            }
        })?;

    let mut map = Map::new();
    map.insert(
        "run".to_string(),
        serde_json::to_value(dto_from_run(&run)).unwrap_or(Value::Null),
    );
    Ok(attach_rotated_grant(
        state,
        &user_uuid,
        &meta.session_token,
        &params.page_id,
        expires,
        grant_epoch,
        map,
    ))
}

fn handle_list_scheduled_exec_runs(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let id = req.get_param_str("id").unwrap_or_default();
    let _row = tasks::get_scheduled_exec(&state.db, &id)
        .map_err(|e| {
            JsonRpcError::new(
                INTERNAL_ERROR,
                format!("Failed to list scheduled task runs: {e}"),
                None,
            )
        })?
        .ok_or_else(|| JsonRpcError::new(NOT_FOUND, ERR_NOT_FOUND, None))?;
    let runs = tasks::list_scheduled_exec_runs(&state.db, &id, execschedule::RUN_HISTORY).map_err(
        |e| {
            JsonRpcError::new(
                INTERNAL_ERROR,
                format!("Failed to list scheduled task runs: {e}"),
                None,
            )
        },
    )?;
    let out: Vec<ScheduledExecRunDto> = runs.iter().map(dto_from_run).collect();
    Ok(json!({ "runs": out }))
}

fn scheduled_exec_store_err(err: &str) -> JsonRpcError {
    if err == ERR_RECORD_NOT_FOUND {
        JsonRpcError::new(NOT_FOUND, ERR_NOT_FOUND, None)
    } else {
        JsonRpcError::new(
            INTERNAL_ERROR,
            format!("Failed to update scheduled task: {err}"),
            None,
        )
    }
}
