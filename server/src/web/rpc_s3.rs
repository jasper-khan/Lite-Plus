use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use chrono::{DateTime, Duration as ChronoDuration, NaiveDate, Utc};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::database::auditlog;
use crate::database::billing::{
    BillingError, EntryQuery, PeriodQuery, ServerQuery, TrafficResetInput,
};
use crate::database::clients;
use crate::database::config;
use crate::database::models::Client;
use crate::database::notification::{
    self, LoadNotification, OfflineNotification, PingLossNotification, TrafficReportNotification,
};
use crate::database::notification_defaults::{
    self, LatencyAnomalyNotificationDefaultConfig, OfflineNotificationDefaultConfig,
    PingLossNotificationDefaultConfig, TrafficReportDefaultConfig, LATENCY_ALERT_LOW,
};
use crate::database::ping_tasks::PingTask;
use crate::database::return_route::{
    ReturnRouteEventItem, ReturnRouteEventQuery, ReturnRouteSummary, ReturnRouteTask,
    ReturnRouteTaskBatchEdit, ReturnRouteTaskQuery, ReturnRouteTemplate,
    ReturnRouteTemplateBatchEdit,
};
use crate::database::trafficledger::{billable_usage, Usage};
use crate::protocol::v2;
use crate::rpc::{
    ContextMeta, JsonRpcError, JsonRpcRequest, INTERNAL_ERROR, INVALID_PARAMS, NOT_FOUND,
    ROLE_ADMIN,
};
use crate::utils::message_sender::{EventMessage, MessageSenderProviderRow, MessageSenderService};
use crate::utils::timeutil;
use crate::web::jsonrpc::{deny_api_key, load_dashboard_timezone};
use crate::web::state::AppState;

fn is_admin(meta: &ContextMeta) -> bool {
    meta.principal.has_role(ROLE_ADMIN)
}

fn bind_params<T: serde::de::DeserializeOwned>(req: &JsonRpcRequest) -> Result<T, JsonRpcError> {
    serde_json::from_value(req.params.clone().unwrap_or(json!({})))
        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, format!("Invalid params: {e}"), None))
}

fn bind_params_or_default<T: serde::de::DeserializeOwned + Default>(req: &JsonRpcRequest) -> T {
    req.params
        .as_ref()
        .and_then(|v| serde_json::from_value::<T>(v.clone()).ok())
        .unwrap_or_default()
}

fn to_json<T: Serialize>(v: T) -> Result<Value, JsonRpcError> {
    serde_json::to_value(v)
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, format!("serialize response: {e}"), None))
}

// ============================================================================
// Register ALL 68 Batch S3 RPC2 Methods
// ============================================================================

pub fn register_s3_methods(state: &Arc<AppState>) {
    let rpc = &state.rpc;

    // --- Public (2) ---
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            "public",
            "getPublicPingTasks",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_public_get_ping_tasks(&st) })
            }),
            "List public ping tasks",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            "public",
            "getPublicReturnRoutes",
            Arc::new(move |meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_public_get_return_routes(&st, &meta) })
            }),
            "List public return-route lines",
        );
    }

    // --- Ping Tasks (5) ---
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "addPingTask",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_add_ping_task(&st, &req) })
            }),
            "Create a ping task",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "deletePingTask",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_delete_ping_task(&st, &req).await })
            }),
            "Delete ping tasks by ids",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "editPingTask",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_edit_ping_task(&st, &req).await })
            }),
            "Edit ping tasks",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getAllPingTasks",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let list = st
                        .ping_tasks
                        .get_all_ping_tasks()
                        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
                    to_json(list)
                })
            }),
            "List all ping tasks",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "orderPingTask",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_order_ping_task(&st, &req) })
            }),
            "Reorder ping tasks (map of id->weight)",
        );
    }

    // --- ReturnRoute (19) ---
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getReturnRouteOverview",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let out = st
                        .return_route
                        .get_overview()
                        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
                    to_json(out)
                })
            }),
            "List return route tasks, current states and events",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getReturnRouteSummary",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let out = st
                        .return_route
                        .get_summary()
                        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
                    to_json(out)
                })
            }),
            "Get return route monitoring counters",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "queryReturnRouteTasks",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let q: ReturnRouteTaskQuery = bind_params(&req)?;
                    let out = st
                        .return_route
                        .query_tasks(q)
                        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
                    to_json(out)
                })
            }),
            "Query return route tasks and current states with filters and pagination",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "queryReturnRouteEvents",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let q: ReturnRouteEventQuery = bind_params(&req)?;
                    let out = st
                        .return_route
                        .query_events(q)
                        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
                    to_json(out)
                })
            }),
            "Query return route events with filters and pagination",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "addReturnRouteTask",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let mut task: ReturnRouteTask = bind_params(&req)?;
                    let (id, dispatched) = st
                        .return_route
                        .add_task(&mut task)
                        .await
                        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
                    Ok(json!({ "task_id": id, "dispatched": dispatched }))
                })
            }),
            "Create a return route task",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "editReturnRouteTask",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let mut task: ReturnRouteTask = bind_params(&req)?;
                    st.return_route
                        .edit_task(&mut task)
                        .await
                        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
                    Ok(Value::Null)
                })
            }),
            "Edit a return route task",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "batchEditReturnRouteTasks",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let params: ReturnRouteTaskBatchEdit = bind_params(&req)?;
                    st.return_route
                        .edit_tasks_batch(params)
                        .await
                        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
                    Ok(Value::Null)
                })
            }),
            "Edit multiple return route tasks",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "deleteReturnRouteTask",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    #[derive(Deserialize)]
                    struct Params {
                        ids: Vec<u64>,
                    }
                    let p: Params = bind_params(&req).map_err(|_| {
                        JsonRpcError::new(INVALID_PARAMS, "ids are required", None)
                    })?;
                    if p.ids.is_empty() {
                        return Err(JsonRpcError::new(INVALID_PARAMS, "ids are required", None));
                    }
                    st.return_route
                        .delete_tasks(&p.ids)
                        .await
                        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
                    Ok(Value::Null)
                })
            }),
            "Delete return route tasks",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "probeReturnRouteNow",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_probe_return_route_now(&st, &req) })
            }),
            "Dispatch a return route probe immediately",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getReturnRouteRules",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move { to_json(st.return_route.get_rules()) })
            }),
            "Get the active return route signature rules and reload status",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "reloadReturnRouteRules",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    match st.return_route.reload_rules() {
                        Ok(view) => to_json(view),
                        Err(err) => {
                            let view = serde_json::to_value(st.return_route.get_rules()).ok();
                            Err(JsonRpcError::new(INVALID_PARAMS, err, view))
                        }
                    }
                })
            }),
            "Reload return route signature rules from disk",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "updateReturnRouteRules",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let rules_val = req
                        .params
                        .as_ref()
                        .and_then(|v| v.get("rules"))
                        .cloned()
                        .filter(|v| !v.is_null())
                        .ok_or_else(|| {
                            JsonRpcError::new(INVALID_PARAMS, "rules are required", None)
                        })?;
                    let raw = if let Some(s) = rules_val.as_str() {
                        s.as_bytes().to_vec()
                    } else {
                        serde_json::to_vec(&rules_val)
                            .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e.to_string(), None))?
                    };
                    if raw.is_empty() {
                        return Err(JsonRpcError::new(INVALID_PARAMS, "rules are required", None));
                    }
                    match st.return_route.update_rules(&raw) {
                        Ok(view) => to_json(view),
                        Err(err) => {
                            let view = serde_json::to_value(st.return_route.get_rules()).ok();
                            Err(JsonRpcError::new(INVALID_PARAMS, err, view))
                        }
                    }
                })
            }),
            "Validate, store and activate return route signature rules",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "refreshReturnRouteBGPRules",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    match st.return_route.refresh_bgp_rules().await {
                        Ok(view) => to_json(view),
                        Err(err) => {
                            let view = serde_json::to_value(st.return_route.get_rules()).ok();
                            Err(JsonRpcError::new(INTERNAL_ERROR, err, view))
                        }
                    }
                })
            }),
            "Download and activate the latest filtered BGP prefix rules",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "listReturnRouteTemplates",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let list = st
                        .return_route
                        .list_templates()
                        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
                    to_json(list)
                })
            }),
            "List return route templates",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "addReturnRouteTemplate",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let mut tpl: ReturnRouteTemplate = bind_params(&req)?;
                    let id = st
                        .return_route
                        .add_template(&mut tpl)
                        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
                    Ok(json!({ "template_id": id }))
                })
            }),
            "Create a return route template",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "editReturnRouteTemplate",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let mut tpl: ReturnRouteTemplate = bind_params(&req)?;
                    st.return_route
                        .edit_template(&mut tpl)
                        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
                    Ok(Value::Null)
                })
            }),
            "Edit a return route template",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "batchEditReturnRouteTemplates",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let p: ReturnRouteTemplateBatchEdit = bind_params(&req)?;
                    st.return_route
                        .edit_templates_batch(p)
                        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
                    Ok(Value::Null)
                })
            }),
            "Edit multiple return route templates",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "deleteReturnRouteTemplates",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    #[derive(Deserialize)]
                    struct Params {
                        ids: Vec<u64>,
                    }
                    let p: Params = bind_params(&req).map_err(|_| {
                        JsonRpcError::new(INVALID_PARAMS, "ids are required", None)
                    })?;
                    if p.ids.is_empty() {
                        return Err(JsonRpcError::new(INVALID_PARAMS, "ids are required", None));
                    }
                    st.return_route
                        .delete_templates(&p.ids)
                        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
                    Ok(Value::Null)
                })
            }),
            "Delete return route templates",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "applyReturnRouteTemplates",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    #[derive(Deserialize, Default)]
                    #[serde(default)]
                    struct Params {
                        template_ids: Vec<u64>,
                        clients: Vec<String>,
                    }
                    let p: Params = bind_params(&req)?;
                    let res = st
                        .return_route
                        .apply_templates(&p.template_ids, &p.clients)
                        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
                    to_json(res)
                })
            }),
            "Create return route tasks from templates for selected servers",
        );
    }

    // --- Notifications: Load & Alert Center (8) ---
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "addLoadNotification",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_add_load_notification(&st, &req) })
            }),
            "Create a load notification",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "deleteLoadNotification",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_delete_load_notification(&st, &req) })
            }),
            "Delete load notifications by ids",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "editLoadNotification",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_edit_load_notification(&st, &req) })
            }),
            "Edit load notifications",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getAllLoadNotifications",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let list = notification::get_all_load_notifications(&st.db)
                        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
                    to_json(list)
                })
            }),
            "List all load notifications",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "listCurrentLoadAlerts",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let list = notification::list_current_load_alerts(&st.db, Utc::now())
                        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
                    to_json(list)
                })
            }),
            "List active load alerts",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "setLoadAlertSilence",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    #[derive(Deserialize)]
                    struct Params {
                        notification_id: u64,
                        client: String,
                        mode: String,
                    }
                    let p: Params = bind_params(&req).map_err(|_| {
                        JsonRpcError::new(INVALID_PARAMS, "Invalid request data", None)
                    })?;
                    notification::set_load_alert_silence(
                        &st.db,
                        p.notification_id,
                        &p.client,
                        &p.mode,
                        Utc::now(),
                    )
                    .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
                    Ok(Value::Null)
                })
            }),
            "Silence or unsilence an active load alert",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "listAlertCenter",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let online: HashSet<String> =
                        st.agent_hub.get_all_online_uuids().into_iter().collect();
                    let list = notification::list_alert_center(&st.db, Utc::now(), &online)
                        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
                    to_json(list)
                })
            }),
            "List current alerts and active silences",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "setAlertCenterSilence",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    #[derive(Deserialize, Default)]
                    #[serde(default)]
                    struct Params {
                        kind: String,
                        id: String,
                        target: String,
                        label: String,
                        mode: String,
                    }
                    let p: Params = bind_params(&req).map_err(|_| {
                        JsonRpcError::new(INVALID_PARAMS, "Invalid request data", None)
                    })?;
                    let target = if p.target.is_empty() { &p.id } else { &p.target };
                    notification::set_alert_center_silence(
                        &st.db,
                        &p.kind,
                        target,
                        &p.label,
                        &p.mode,
                        Utc::now(),
                    )
                    .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
                    Ok(Value::Null)
                })
            }),
            "Silence or unsilence an alert from the alert center",
        );
    }

    // --- Notifications: Offline (6) ---
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "listOfflineNotifications",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let list = notification::list_offline_notifications(&st.db).map_err(|e| {
                        JsonRpcError::new(
                            INTERNAL_ERROR,
                            format!("Failed to list offline notifications: {e}"),
                            None,
                        )
                    })?;
                    to_json(list)
                })
            }),
            "List offline notifications",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "editOfflineNotification",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_edit_offline_notification(&st, &req) })
            }),
            "Edit offline notifications",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "enableOfflineNotification",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_set_offline_enable(&st, &req, true) })
            }),
            "Enable offline notifications for clients",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "disableOfflineNotification",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_set_offline_enable(&st, &req, false) })
            }),
            "Disable offline notifications for clients",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getOfflineNotificationDefault",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let val = notification_defaults::get_offline_default(&st.config)
                        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
                    to_json(val)
                })
            }),
            "Get the default offline notification for new clients",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "setOfflineNotificationDefault",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let val: OfflineNotificationDefaultConfig = bind_params(&req)?;
                    notification_defaults::set_offline_default(&st.config, val.clone())
                        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
                    to_json(val)
                })
            }),
            "Set the default offline notification for new clients",
        );
    }

    // --- Notifications: Traffic Report (7) ---
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "listTrafficReportNotifications",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let list =
                        notification::list_traffic_report_notifications(&st.db).map_err(|e| {
                            JsonRpcError::new(
                                INTERNAL_ERROR,
                                format!("Failed to list traffic report notifications: {e}"),
                                None,
                            )
                        })?;
                    to_json(list)
                })
            }),
            "List traffic report notifications",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "editTrafficReportNotifications",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_edit_traffic_report(&st, &req).await })
            }),
            "Edit traffic report notifications",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "enableTrafficReportNotifications",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let uuids: Vec<String> = serde_json::from_value(
                        req.params.clone().unwrap_or(Value::Null),
                    )
                    .map_err(|e| {
                        JsonRpcError::new(INVALID_PARAMS, format!("Invalid request body: {e}"), None)
                    })?;
                    notification::enable_traffic_report_notifications(
                        &st.db,
                        &st.metrics,
                        &st.traffic_ledger,
                        &uuids,
                    )
                    .await
                        .map_err(|e| {
                            JsonRpcError::new(
                                INTERNAL_ERROR,
                                format!("Failed to enable traffic report notifications: {e}"),
                                None,
                            )
                        })?;
                    Ok(Value::Null)
                })
            }),
            "Enable traffic report notifications",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "disableTrafficReportNotifications",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let uuids: Vec<String> = serde_json::from_value(
                        req.params.clone().unwrap_or(Value::Null),
                    )
                    .map_err(|e| {
                        JsonRpcError::new(INVALID_PARAMS, format!("Invalid request body: {e}"), None)
                    })?;
                    notification::disable_traffic_report_notifications(&st.db, &uuids).map_err(
                        |e| {
                            JsonRpcError::new(
                                INTERNAL_ERROR,
                                format!("Failed to disable traffic report notifications: {e}"),
                                None,
                            )
                        },
                    )?;
                    Ok(Value::Null)
                })
            }),
            "Disable traffic report notifications",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getTrafficReportDefault",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let val = notification_defaults::get_traffic_report_default(&st.config)
                        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
                    to_json(val)
                })
            }),
            "Get the default traffic report for new clients",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "setTrafficReportDefault",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let val: TrafficReportDefaultConfig = bind_params(&req)?;
                    notification_defaults::set_traffic_report_default(&st.config, val.clone())
                        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
                    to_json(val)
                })
            }),
            "Set the default traffic report for new clients",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "sendDailyTrafficReport",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let res = st
                        .notifier
                        .send_daily_traffic_report_now()
                        .await
                        .map_err(|e| {
                            JsonRpcError::new(
                                INTERNAL_ERROR,
                                format!("Failed to send daily traffic report: {e}"),
                                None,
                            )
                        })?;
                    to_json(res)
                })
            }),
            "Send the daily traffic report immediately",
        );
    }

    // --- Notifications: Ping Loss & Latency Anomaly (9) ---
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "listPingLossNotifications",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let list = notification::list_ping_loss_notifications(&st.db).map_err(|e| {
                        JsonRpcError::new(
                            INTERNAL_ERROR,
                            format!("Failed to list ping loss notifications: {e}"),
                            None,
                        )
                    })?;
                    to_json(list)
                })
            }),
            "List ping loss notifications",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "addPingLossNotification",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let mut p: PingLossNotification = bind_params(&req)?;
                    let id = notification::add_ping_loss_notification(&st.db, p.clone())
                        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
                    p.id = 0;
                    record_ping_loss_saves(&st, &meta, &[p]);
                    Ok(json!({ "id": id }))
                })
            }),
            "Create a ping loss notification",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "editPingLossNotifications",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    #[derive(Deserialize)]
                    struct Params {
                        notifications: Vec<PingLossNotification>,
                    }
                    let p: Params = bind_params(&req)?;
                    notification::edit_ping_loss_notifications(&st.db, &p.notifications)
                        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
                    record_ping_loss_saves(&st, &meta, &p.notifications);
                    Ok(Value::Null)
                })
            }),
            "Edit ping loss notifications",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "upsertPingLossNotifications",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    #[derive(Deserialize)]
                    struct Params {
                        notifications: Vec<PingLossNotification>,
                    }
                    let p: Params = bind_params(&req)?;
                    notification::upsert_ping_loss_notifications(&st.db, &p.notifications)
                        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
                    record_ping_loss_saves(&st, &meta, &p.notifications);
                    Ok(Value::Null)
                })
            }),
            "Create or edit ping loss notifications in a batch",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "deletePingLossNotifications",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    #[derive(Deserialize)]
                    struct Params {
                        id: Vec<u64>,
                    }
                    let p: Params = bind_params(&req)?;
                    let subjects = load_ping_loss_audit_subjects(&st, &p.id);
                    notification::delete_ping_loss_notifications(&st.db, &p.id)
                        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
                    record_ping_loss_deletes(&st, &meta, &subjects);
                    Ok(Value::Null)
                })
            }),
            "Delete ping loss notifications",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getPingLossNotificationDefault",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let val = notification_defaults::get_ping_loss_default(&st.config)
                        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
                    to_json(val)
                })
            }),
            "Get the default ping loss notification for new clients",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "setPingLossNotificationDefault",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let val: PingLossNotificationDefaultConfig = bind_params(&req)?;
                    notification_defaults::set_ping_loss_default(&st.config, val.clone())
                        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
                    auditlog::event(
                        &st.db,
                        &meta.remote_ip,
                        &meta.user_uuid,
                        "info",
                        "audit.ping_loss_default",
                        None,
                    );
                    to_json(val)
                })
            }),
            "Set the default ping loss notification for new clients",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getLatencyAnomalyNotificationDefault",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let val = notification_defaults::get_latency_anomaly_default(&st.config)
                        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
                    to_json(val)
                })
            }),
            "Get the default latency anomaly notification for new clients",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "setLatencyAnomalyNotificationDefault",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let val: LatencyAnomalyNotificationDefaultConfig = bind_params(&req)?;
                    notification_defaults::set_latency_anomaly_default(&st.config, val.clone())
                        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
                    auditlog::event(
                        &st.db,
                        &meta.remote_ip,
                        &meta.user_uuid,
                        "info",
                        "audit.ping_latency_default",
                        None,
                    );
                    to_json(val)
                })
            }),
            "Set the default latency anomaly notification for new clients",
        );
    }

    // --- Billing Center (9) ---
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getBillingOverview",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_get_billing_overview(&st, &req) })
            }),
            "Get the billing center overview",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getBillingServers",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_get_billing_servers(&st, &req) })
            }),
            "List server billing terms and totals",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getBillingMonthly",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_get_billing_monthly(&st, &req) })
            }),
            "List monthly billing periods",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getBillingYearly",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_get_billing_yearly(&st, &req) })
            }),
            "List yearly billing periods",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getBillingEntries",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_get_billing_entries(&st, &req) })
            }),
            "List immutable billing entries",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "createBillingTrafficReset",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_create_billing_traffic_reset(&st, &meta, &req) })
            }),
            "Record a traffic reset cost",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "createBillingIPChange",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_create_billing_ip_change(&st, &meta, &req) })
            }),
            "Record an IP change cost",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "createBillingOneTimeFee",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_create_billing_one_time_fee(&st, &meta, &req) })
            }),
            "Record a one-time fee",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "voidBillingEntry",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_void_billing_entry(&st, &meta, &req) })
            }),
            "Void a billing entry with a reversal",
        );
    }

    // --- Message Sender Provider & Test (3) ---
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getMessageSenderProvider",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_get_message_sender(&st, &meta, &req) })
            }),
            "Get message sender provider config or templates",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "setMessageSenderProvider",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_set_message_sender(&st, &meta, &req).await })
            }),
            "Set message sender provider config",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "testSendMessage",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_test_send_message(&st, &req).await })
            }),
            "Send a test notification",
        );
    }
}

// ============================================================================
// Public Handlers
// ============================================================================

fn handle_public_get_ping_tasks(state: &AppState) -> Result<Value, JsonRpcError> {
    let tasks = state
        .ping_tasks
        .get_all_ping_tasks()
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    #[derive(Serialize)]
    struct PublicPingTask {
        id: u64,
        name: String,
        clients: Vec<String>,
        default_on: bool,
        #[serde(rename = "type")]
        task_type: String,
        interval: i32,
        weight: i32,
    }
    let out: Vec<PublicPingTask> = tasks
        .into_iter()
        .map(|t| PublicPingTask {
            id: t.id,
            name: t.name,
            clients: t.clients,
            default_on: t.default_on,
            task_type: t.task_type,
            interval: t.interval,
            weight: t.weight,
        })
        .collect();
    to_json(out)
}

fn handle_public_get_return_routes(
    state: &AppState,
    meta: &ContextMeta,
) -> Result<Value, JsonRpcError> {
    let out = state
        .return_route
        .list_public_return_routes(is_admin(meta))
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    to_json(out)
}

// ============================================================================
// Ping Task Handlers
// ============================================================================

fn handle_admin_add_ping_task(
    state: &AppState,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Params {
        clients: Vec<String>,
        default_on: bool,
        name: String,
        target: String,
        #[serde(rename = "type")]
        task_type: String,
        interval: i32,
    }
    let p: Params = bind_params_or_default(req);
    if p.name.is_empty() || p.target.is_empty() || p.task_type.is_empty() || p.interval == 0 {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "name, target, type and interval are required",
            None,
        ));
    }
    if !p.default_on && p.clients.is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "clients is required when default_on is false",
            None,
        ));
    }
    let task_id = state
        .ping_tasks
        .add_ping_task(p.clients, p.default_on, &p.name, &p.target, &p.task_type, p.interval)
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    Ok(json!({ "task_id": task_id }))
}

async fn handle_admin_delete_ping_task(
    state: &AppState,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Params {
        id: Vec<u64>,
    }
    let p: Params = bind_params_or_default(req);
    if p.id.is_empty() {
        return Err(JsonRpcError::new(INVALID_PARAMS, "id is required", None));
    }
    let detached = state
        .ping_tasks
        .delete_ping_task(&p.id)
        .await
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    if !detached.is_empty() {
        state.return_route.recompute_mainland_keys(&detached).await;
    }
    Ok(Value::Null)
}

async fn handle_admin_edit_ping_task(
    state: &AppState,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Params {
        tasks: Vec<Option<PingTask>>,
    }
    let p: Params = bind_params_or_default(req);
    if p.tasks.is_empty() {
        return Err(JsonRpcError::new(INVALID_PARAMS, "Invalid request data", None));
    }
    let mut valid = Vec::with_capacity(p.tasks.len());
    for item in p.tasks {
        let Some(t) = item else {
            return Err(JsonRpcError::new(INVALID_PARAMS, "Invalid request data", None));
        };
        valid.push(t);
    }
    state
        .ping_tasks
        .edit_ping_tasks(&valid)
        .await
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    Ok(Value::Null)
}

fn handle_admin_order_ping_task(
    state: &AppState,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let raw: HashMap<String, i32> = serde_json::from_value(
        req.params.clone().unwrap_or(Value::Null),
    )
    .map_err(|e| {
        JsonRpcError::new(
            INVALID_PARAMS,
            format!("Invalid or missing request body: {e}"),
            None,
        )
    })?;
    let mut order = HashMap::with_capacity(raw.len());
    for (id_str, weight) in raw {
        let id: u64 = id_str.parse().map_err(|_| {
            JsonRpcError::new(INVALID_PARAMS, format!("Invalid task id: {id_str}"), None)
        })?;
        order.insert(id, weight);
    }
    state
        .ping_tasks
        .update_ping_task_order(&order)
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    Ok(Value::Null)
}

// ============================================================================
// ReturnRoute Probe Handler
// ============================================================================

fn handle_admin_probe_return_route_now(
    state: &AppState,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    #[derive(Deserialize)]
    struct Params {
        id: u64,
    }
    let p: Params = bind_params(req)
        .map_err(|_| JsonRpcError::new(INVALID_PARAMS, "id is required", None))?;
    if p.id == 0 {
        return Err(JsonRpcError::new(INVALID_PARAMS, "id is required", None));
    }
    match state.return_route.run_task_now(p.id) {
        Ok(true) => Ok(json!({ "dispatched": true })),
        Ok(false) => Err(JsonRpcError::new(
            INTERNAL_ERROR,
            "agent is offline or does not support route probes",
            None,
        )),
        Err(e) => Err(JsonRpcError::new(INVALID_PARAMS, e, None)),
    }
}

// ============================================================================
// Notification Handlers
// ============================================================================

fn handle_admin_add_load_notification(
    state: &AppState,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Params {
        clients: Vec<String>,
        default_on: bool,
        name: String,
        metric: String,
        threshold: f32,
        ratio: f32,
        interval: i32,
    }
    let p: Params = bind_params_or_default(req);
    if p.metric.is_empty() || p.threshold == 0.0 || p.ratio == 0.0 || p.interval == 0 {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "metric, threshold, ratio and interval are required",
            None,
        ));
    }
    if !p.default_on && p.clients.is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "clients is required when default_on is false",
            None,
        ));
    }
    if p.interval > 4 * 60 || p.interval <= 0 {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "Interval must be between 1 and 240 minutes",
            None,
        ));
    }
    if p.ratio <= 0.0 || p.ratio > 1.0 {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "Ratio must be between 0 and 1",
            None,
        ));
    }
    let task_id = notification::add_load_notification(
        &state.db,
        p.clients,
        p.default_on,
        &p.name,
        &p.metric,
        p.threshold,
        p.ratio,
        p.interval,
    )
    .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    let _ = state.notifier.reload_load_notification_schedule();
    Ok(json!({ "task_id": task_id }))
}

fn handle_admin_delete_load_notification(
    state: &AppState,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Params {
        id: Vec<u64>,
    }
    let p: Params = bind_params_or_default(req);
    if p.id.is_empty() {
        return Err(JsonRpcError::new(INVALID_PARAMS, "id is required", None));
    }
    notification::delete_load_notifications(&state.db, &p.id)
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    let _ = state.notifier.reload_load_notification_schedule();
    Ok(Value::Null)
}

fn handle_admin_edit_load_notification(
    state: &AppState,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    #[derive(Deserialize)]
    struct Params {
        notifications: Vec<LoadNotification>,
    }
    let p: Params = bind_params(req)
        .map_err(|_| JsonRpcError::new(INVALID_PARAMS, "Invalid request data", None))?;
    notification::edit_load_notifications(&state.db, &p.notifications)
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    let _ = state.notifier.reload_load_notification_schedule();
    Ok(Value::Null)
}

fn handle_admin_edit_offline_notification(
    state: &AppState,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let items: Vec<OfflineNotification> = serde_json::from_value(
        req.params.clone().unwrap_or(Value::Null),
    )
    .map_err(|e| JsonRpcError::new(INVALID_PARAMS, format!("Invalid request body: {e}"), None))?;
    if items.is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "At least one notification is required",
            None,
        ));
    }
    for item in &items {
        if item.client.is_empty() {
            return Err(JsonRpcError::new(
                INVALID_PARAMS,
                "Client UUID cannot be empty",
                None,
            ));
        }
        if item.grace_period <= 0 {
            return Err(JsonRpcError::new(
                INVALID_PARAMS,
                "GracePeriod must be a positive integer",
                None,
            ));
        }
    }
    notification::edit_offline_notifications(&state.db, &items).map_err(|e| {
        JsonRpcError::new(
            INTERNAL_ERROR,
            format!("Failed to edit offline notifications: {e}"),
            None,
        )
    })?;
    Ok(Value::Null)
}

fn handle_admin_set_offline_enable(
    state: &AppState,
    req: &JsonRpcRequest,
    enable: bool,
) -> Result<Value, JsonRpcError> {
    let uuids: Vec<String> = serde_json::from_value(req.params.clone().unwrap_or(Value::Null))
        .map_err(|e| {
            JsonRpcError::new(INVALID_PARAMS, format!("Invalid request body: {e}"), None)
        })?;
    notification::set_offline_notifications_enabled(&state.db, &uuids, enable).map_err(|e| {
        JsonRpcError::new(
            INTERNAL_ERROR,
            format!("Failed to update offline notifications: {e}"),
            None,
        )
    })?;
    Ok(Value::Null)
}

async fn handle_admin_edit_traffic_report(
    state: &AppState,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let items: Vec<TrafficReportNotification> = serde_json::from_value(
        req.params.clone().unwrap_or(Value::Null),
    )
    .map_err(|e| JsonRpcError::new(INVALID_PARAMS, format!("Invalid request body: {e}"), None))?;
    if items.is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "At least one notification is required",
            None,
        ));
    }
    for item in &items {
        notification::validate_traffic_report_notification(item)
            .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
    }
    notification::edit_traffic_report_notifications(
        &state.db,
        &state.metrics,
        &state.traffic_ledger,
        &items,
    )
    .await
        .map_err(|e| {
            JsonRpcError::new(
                INTERNAL_ERROR,
                format!("Failed to edit traffic report notifications: {e}"),
                None,
            )
        })?;
    Ok(Value::Null)
}

// --- Ping Loss Audit Helpers (1:1 port of Go ping_loss_audit.go) ---

struct PingLossAuditSubject {
    id: u64,
    name: String,
    task: String,
}

fn ping_task_audit_name(state: &AppState, id: u64) -> String {
    if id == 0 {
        return String::new();
    }
    let name: Option<String> = state
        .db
        .with_conn(|conn| {
            conn.query_row(
                "SELECT name FROM ping_tasks WHERE id = ?1 LIMIT 1",
                params![id as i64],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()
            .map(Option::flatten)
        })
        .ok()
        .flatten();
    match name {
        Some(n) if !n.trim().is_empty() => n.trim().to_string(),
        _ => format!("#{id}"),
    }
}

fn record_ping_loss_saves(state: &AppState, meta: &ContextMeta, items: &[PingLossNotification]) {
    let subjects: Vec<PingLossAuditSubject> = items
        .iter()
        .map(|item| PingLossAuditSubject {
            id: item.id,
            name: state.clients.display_name(&item.client),
            task: ping_task_audit_name(state, item.task_id),
        })
        .collect();
    if subjects.is_empty() {
        return;
    }
    if subjects.len() == 1 {
        let key = if subjects[0].id == 0 {
            "audit.ping_loss_add"
        } else {
            "audit.ping_loss_edit"
        };
        auditlog::event_pairs(
            &state.db,
            &meta.remote_ip,
            &meta.user_uuid,
            "info",
            key,
            &[("name", &subjects[0].name), ("task", &subjects[0].task)],
        );
        return;
    }
    let created = subjects.iter().filter(|s| s.id == 0).count();
    let key = if created == subjects.len() {
        "audit.ping_loss_add_batch"
    } else {
        "audit.ping_loss_edit_batch"
    };
    let count_str = subjects.len().to_string();
    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "info",
        key,
        &[("count", &count_str)],
    );
}

fn load_ping_loss_audit_subjects(state: &AppState, ids: &[u64]) -> Vec<PingLossAuditSubject> {
    if ids.is_empty() {
        return Vec::new();
    }
    let rows: Vec<(u64, String, u64)> = state
        .db
        .with_conn(|conn| {
            let ph: Vec<String> = (1..=ids.len()).map(|i| format!("?{i}")).collect();
            let sql = format!(
                "SELECT id, client, task_id FROM ping_loss_notifications WHERE id IN ({})",
                ph.join(",")
            );
            let mut stmt = conn.prepare(&sql)?;
            let vals: Vec<i64> = ids.iter().map(|&id| id as i64).collect();
            let refs: Vec<&dyn rusqlite::ToSql> =
                vals.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
            let mapped = stmt.query_map(refs.as_slice(), |r| {
                Ok((
                    r.get::<_, i64>(0)? as u64,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)? as u64,
                ))
            })?;
            let mut out = Vec::new();
            for r in mapped {
                out.push(r?);
            }
            Ok(out)
        })
        .unwrap_or_default();

    if rows.is_empty() {
        if ids.len() == 1 {
            let label = format!("#{}", ids[0]);
            return vec![PingLossAuditSubject {
                id: ids[0],
                name: label.clone(),
                task: label,
            }];
        }
        return ids
            .iter()
            .map(|&id| PingLossAuditSubject {
                id,
                name: String::new(),
                task: String::new(),
            })
            .collect();
    }
    rows.into_iter()
        .map(|(id, client, task_id)| PingLossAuditSubject {
            id,
            name: state.clients.display_name(&client),
            task: ping_task_audit_name(state, task_id),
        })
        .collect()
}

fn record_ping_loss_deletes(
    state: &AppState,
    meta: &ContextMeta,
    subjects: &[PingLossAuditSubject],
) {
    if subjects.is_empty() {
        return;
    }
    if subjects.len() == 1 {
        auditlog::event_pairs(
            &state.db,
            &meta.remote_ip,
            &meta.user_uuid,
            "warn",
            "audit.ping_loss_delete",
            &[("name", &subjects[0].name), ("task", &subjects[0].task)],
        );
    } else {
        let count_str = subjects.len().to_string();
        auditlog::event_pairs(
            &state.db,
            &meta.remote_ip,
            &meta.user_uuid,
            "warn",
            "audit.ping_loss_delete_batch",
            &[("count", &count_str)],
        );
    }
}

// ============================================================================
// Billing Handlers
// ============================================================================

fn param_as_string(obj: &serde_json::Map<String, Value>, key: &str) -> String {
    match obj.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn params_map(req: &JsonRpcRequest) -> Result<serde_json::Map<String, Value>, JsonRpcError> {
    match req.params.clone() {
        None | Some(Value::Null) => Ok(serde_json::Map::new()),
        Some(Value::Object(m)) => Ok(m),
        _ => Err(invalid_billing_params("request params must be an object")),
    }
}

fn invalid_billing_params(msg: impl std::fmt::Display) -> JsonRpcError {
    JsonRpcError::new(
        INVALID_PARAMS,
        format!("Invalid billing request: {msg}"),
        None,
    )
}

fn billing_rpc_error(err: BillingError) -> JsonRpcError {
    match err {
        BillingError::InvalidInput(_) | BillingError::NotFound(_) => invalid_billing_params(err),
        BillingError::Internal(msg) => JsonRpcError::new(INTERNAL_ERROR, msg, None),
    }
}

fn billing_page_params(page_val: &str, size_val: &str) -> Result<(i32, i32), String> {
    let page = if page_val.is_empty() {
        1
    } else {
        let p: i32 = page_val
            .parse()
            .map_err(|_| "page must be a positive integer".to_string())?;
        if p < 1 {
            return Err("page must be a positive integer".to_string());
        }
        p
    };
    let size = if size_val.is_empty() {
        10
    } else {
        let s: i32 = size_val
            .parse()
            .map_err(|_| "page_size must be between 1 and 100".to_string())?;
        if !(1..=100).contains(&s) {
            return Err("page_size must be between 1 and 100".to_string());
        }
        s
    };
    Ok((page, size))
}

fn optional_nonneg_int(val: &str) -> Result<i32, String> {
    if val.is_empty() {
        return Ok(0);
    }
    let parsed: i32 = val
        .parse()
        .map_err(|_| "must be a non-negative integer".to_string())?;
    if parsed < 0 {
        return Err("must be a non-negative integer".to_string());
    }
    Ok(parsed)
}

fn split_csv(val: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for part in val.split(',') {
        let p = part.trim();
        if !p.is_empty() && seen.insert(p.to_string()) {
            out.push(p.to_string());
        }
    }
    out
}

fn parse_years(val: &str) -> Result<Vec<i32>, String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for p in split_csv(val) {
        let y: i32 = p
            .parse()
            .map_err(|_| "years contains an invalid year".to_string())?;
        if !(1..=9999).contains(&y) {
            return Err("years contains an invalid year".to_string());
        }
        if seen.insert(y) {
            out.push(y);
        }
    }
    Ok(out)
}

fn parse_months(val: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for p in split_csv(val) {
        let parts: Vec<&str> = p.split('-').collect();
        if parts.len() != 2 || parts[0].len() != 4 || parts[1].len() != 2 {
            return Err("months contains an invalid month".to_string());
        }
        let y: i32 = parts[0]
            .parse()
            .map_err(|_| "months contains an invalid month".to_string())?;
        let m: u32 = parts[1]
            .parse()
            .map_err(|_| "months contains an invalid month".to_string())?;
        if !(1..=12).contains(&m) || NaiveDate::from_ymd_opt(y, m, 1).is_none() {
            return Err("months contains an invalid month".to_string());
        }
        let key = format!("{y:04}-{m:02}");
        if seen.insert(key.clone()) {
            out.push(key);
        }
    }
    Ok(out)
}

fn validate_billing_date_range(from: &str, to: &str) -> Result<(), String> {
    for (name, val) in [("from", from), ("to", to)] {
        if val.is_empty() {
            continue;
        }
        if NaiveDate::parse_from_str(val, "%Y-%m-%d").is_err() || val.len() != 10 {
            return Err(format!("{name} must use YYYY-MM-DD"));
        }
    }
    if !from.is_empty() && !to.is_empty() && from > to {
        return Err("from must not be after to".to_string());
    }
    Ok(())
}

fn handle_admin_get_billing_overview(
    state: &AppState,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let m = params_map(req)?;
    let currency = param_as_string(&m, "currency");
    let res = state
        .billing
        .get_overview(&currency, Some(Utc::now()))
        .map_err(billing_rpc_error)?;
    to_json(res)
}

fn handle_admin_get_billing_servers(
    state: &AppState,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let m = params_map(req)?;
    let (page, page_size) =
        billing_page_params(&param_as_string(&m, "page"), &param_as_string(&m, "page_size"))
            .map_err(invalid_billing_params)?;
    let expiry_days = optional_nonneg_int(&param_as_string(&m, "expiry"))
        .map_err(|e| invalid_billing_params(format!("expiry: {e}")))?;
    let q = ServerQuery {
        currency: param_as_string(&m, "currency"),
        search: param_as_string(&m, "q"),
        native_currencies: split_csv(&param_as_string(&m, "native_currencies")),
        regions: split_csv(&param_as_string(&m, "regions")),
        groups: split_csv(&param_as_string(&m, "groups")),
        expiry_days,
        page,
        page_size,
        now: Some(Utc::now()),
    };
    let res = state.billing.get_servers(q).map_err(billing_rpc_error)?;
    to_json(res)
}

fn bind_period_query(req: &JsonRpcRequest) -> Result<PeriodQuery, JsonRpcError> {
    let m = params_map(req)?;
    let (page, page_size) =
        billing_page_params(&param_as_string(&m, "page"), &param_as_string(&m, "page_size"))
            .map_err(invalid_billing_params)?;
    let years = parse_years(&param_as_string(&m, "years")).map_err(invalid_billing_params)?;
    let months = parse_months(&param_as_string(&m, "months")).map_err(invalid_billing_params)?;
    Ok(PeriodQuery {
        currency: param_as_string(&m, "currency"),
        years,
        months,
        clients: split_csv(&param_as_string(&m, "clients")),
        types: split_csv(&param_as_string(&m, "types")),
        native_currencies: split_csv(&param_as_string(&m, "native_currencies")),
        page,
        page_size,
        now: Some(Utc::now()),
    })
}

fn handle_admin_get_billing_monthly(
    state: &AppState,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let q = bind_period_query(req)?;
    let res = state.billing.get_monthly(q).map_err(billing_rpc_error)?;
    to_json(res)
}

fn handle_admin_get_billing_yearly(
    state: &AppState,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let q = bind_period_query(req)?;
    let res = state.billing.get_yearly(q).map_err(billing_rpc_error)?;
    to_json(res)
}

fn handle_admin_get_billing_entries(
    state: &AppState,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let m = params_map(req)?;
    let (page, page_size) =
        billing_page_params(&param_as_string(&m, "page"), &param_as_string(&m, "page_size"))
            .map_err(invalid_billing_params)?;
    let from = param_as_string(&m, "from");
    let to = param_as_string(&m, "to");
    validate_billing_date_range(&from, &to).map_err(invalid_billing_params)?;
    let q = EntryQuery {
        currency: param_as_string(&m, "currency"),
        client: param_as_string(&m, "client"),
        from,
        to,
        types: split_csv(&param_as_string(&m, "types")),
        q: param_as_string(&m, "q"),
        page,
        page_size,
        now: Some(Utc::now()),
    };
    let res = state.billing.get_entries(q).map_err(billing_rpc_error)?;
    to_json(res)
}

fn handle_admin_create_billing_traffic_reset(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Params {
        uuid: String,
        amount: String,
        currency: String,
        occurred_at: String,
        note: String,
        idempotency_key: String,
    }
    let p: Params = bind_params(req).map_err(|e| invalid_billing_params(e.message))?;
    let occurred_at = if !p.occurred_at.trim().is_empty() {
        let dt = DateTime::parse_from_rfc3339(p.occurred_at.trim())
            .map_err(|_| invalid_billing_params("occurred_at must be RFC3339 with a timezone"))?;
        Some(dt.with_timezone(&Utc))
    } else {
        None
    };
    let entry = state
        .billing
        .create_traffic_reset_entry(TrafficResetInput {
            client: p.uuid.clone(),
            amount: p.amount.clone(),
            currency: p.currency.clone(),
            occurred_at,
            note: p.note,
            idempotency_key: p.idempotency_key,
            operator: meta.user_uuid.clone(),
        })
        .map_err(billing_rpc_error)?;
    let name = state.clients.display_name(&p.uuid);
    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "info",
        "audit.billing_reset",
        &[
            ("name", &name),
            ("amount", &p.amount),
            ("currency", &p.currency),
        ],
    );
    to_json(entry)
}

fn handle_admin_create_billing_ip_change(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Params {
        uuid: String,
        amount: String,
        currency: String,
        note: String,
        idempotency_key: String,
    }
    let p: Params = bind_params(req).map_err(|e| invalid_billing_params(e.message))?;
    let entry = state
        .billing
        .create_ip_change_entry(TrafficResetInput {
            client: p.uuid.clone(),
            amount: p.amount.clone(),
            currency: p.currency.clone(),
            occurred_at: None,
            note: p.note,
            idempotency_key: p.idempotency_key,
            operator: meta.user_uuid.clone(),
        })
        .map_err(billing_rpc_error)?;
    let name = state.clients.display_name(&p.uuid);
    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "info",
        "audit.billing_ip",
        &[
            ("name", &name),
            ("amount", &p.amount),
            ("currency", &p.currency),
        ],
    );
    to_json(entry)
}

fn handle_admin_create_billing_one_time_fee(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Params {
        uuid: String,
        amount: String,
        currency: String,
        note: String,
        idempotency_key: String,
    }
    let p: Params = bind_params(req).map_err(|e| invalid_billing_params(e.message))?;
    let entry = state
        .billing
        .create_one_time_fee_entry(TrafficResetInput {
            client: p.uuid.clone(),
            amount: p.amount.clone(),
            currency: p.currency.clone(),
            occurred_at: None,
            note: p.note,
            idempotency_key: p.idempotency_key,
            operator: meta.user_uuid.clone(),
        })
        .map_err(billing_rpc_error)?;
    let name = state.clients.display_name(&p.uuid);
    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "info",
        "audit.billing_once",
        &[
            ("name", &name),
            ("amount", &p.amount),
            ("currency", &p.currency),
        ],
    );
    to_json(entry)
}

fn handle_admin_void_billing_entry(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let m = params_map(req)?;
    let id_str = param_as_string(&m, "id");
    let reason = param_as_string(&m, "reason");
    let id: u64 = id_str
        .parse()
        .ok()
        .filter(|&v| v > 0)
        .ok_or_else(|| invalid_billing_params("id must be a positive integer"))?;
    let entry = state
        .billing
        .void_entry(id, &reason, &meta.user_uuid)
        .map_err(billing_rpc_error)?;
    let id_text = id.to_string();
    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "warn",
        "audit.billing_void",
        &[("id", &id_text)],
    );
    to_json(entry)
}

// ============================================================================
// Message Sender Provider & Test Handlers
// ============================================================================

fn handle_admin_get_message_sender(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let provider = req.get_param_str("provider").unwrap_or_default();
    if !provider.is_empty() {
        let cfg = state
            .message_sender
            .get_provider_config_by_name(&provider)
            .map_err(|e| JsonRpcError::new(NOT_FOUND, format!("Provider not found: {e}"), None))?;
        return to_json(cfg);
    }
    let providers = MessageSenderService::get_sender_configs();
    if providers.is_empty() {
        return Err(JsonRpcError::new(
            NOT_FOUND,
            "No message sender providers found",
            None,
        ));
    }
    to_json(providers)
}

async fn handle_admin_set_message_sender(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let cfg: MessageSenderProviderRow = bind_params(req).map_err(|e| {
        JsonRpcError::new(
            INVALID_PARAMS,
            format!("Invalid configuration: {}", e.message),
            None,
        )
    })?;
    if cfg.name.is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "Provider name is required",
            None,
        ));
    }
    if !MessageSenderService::provider_exists(&cfg.name) {
        return Err(JsonRpcError::new(
            NOT_FOUND,
            format!("Provider not found: {}", cfg.name),
            None,
        ));
    }
    state
        .message_sender
        .save_provider_config(&cfg)
        .map_err(|e| {
            JsonRpcError::new(
                INTERNAL_ERROR,
                format!("Failed to save message sender provider configuration: {e}"),
                None,
            )
        })?;
    let selected = state
        .message_sender
        .channel_selected(&cfg.name)
        .map_err(|e| {
            JsonRpcError::new(
                INTERNAL_ERROR,
                format!("Failed to read notification routes: {e}"),
                None,
            )
        })?;
    if !selected {
        state.message_sender.unload_provider(&cfg.name);
        return Ok(json!({ "message": "Message sender provider set successfully" }));
    }
    state
        .message_sender
        .load_provider(&cfg.name, &cfg.addition)
        .await
        .map_err(|e| {
            JsonRpcError::new(
                INTERNAL_ERROR,
                format!("Failed to load message sender provider: {e}"),
                None,
            )
        })?;
    Ok(json!({ "message": "Message sender provider set successfully" }))
}

async fn handle_admin_test_send_message(
    state: &AppState,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Params {
        provider: String,
    }
    let p: Params = bind_params(req)
        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, format!("Invalid request: {}", e.message), None))?;
    state
        .message_sender
        .send_test_event_to(
            &p.provider,
            EventMessage {
                kind: String::new(),
                event: "Test".to_string(),
                clients: Vec::new(),
                time: Utc::now(),
                message: "This is a test message from Lite.".to_string(),
                emoji: String::new(),
            },
        )
        .await
        .map_err(|e| {
            JsonRpcError::new(INTERNAL_ERROR, format!("Failed to send message: {e}"), None)
        })?;
    Ok(Value::Null)
}

// ============================================================================
// Dashboard ReturnRoute & 6-Category Alert Builders (1:1 Go admin.dashboard_alerts.go)
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct DashboardReturnRouteSummary {
    #[serde(flatten)]
    pub summary: ReturnRouteSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_event: Option<ReturnRouteEventItem>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

pub fn build_dashboard_return_route(state: &AppState) -> DashboardReturnRouteSummary {
    let summary = match state.return_route.get_summary() {
        Ok(s) => s,
        Err(e) => {
            return DashboardReturnRouteSummary {
                summary: ReturnRouteSummary::default(),
                latest_event: None,
                error: e,
            };
        }
    };
    let latest_event = match state.return_route.query_events(ReturnRouteEventQuery {
        page: 1,
        page_size: 1,
        ..Default::default()
    }) {
        Ok(ev) => ev.events.into_iter().next(),
        Err(e) => {
            return DashboardReturnRouteSummary {
                summary,
                latest_event: None,
                error: e,
            };
        }
    };
    DashboardReturnRouteSummary {
        summary,
        latest_event,
        error: String::new(),
    }
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize)]
pub struct DashboardAlertLatest {
    pub title: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub node_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub node_uuid: String,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub task_id: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub task_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub occurred_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub due_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DashboardAlertAffectedItem {
    pub kind: String,
    pub title: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub node_uuid: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub node_name: String,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub task_id: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub task_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub occurred_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub due_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct DashboardAlertSummary {
    pub current: usize,
    pub affected_nodes: usize,
    pub recovered_today: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_alert: Option<DashboardAlertLatest>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(skip)]
    pub items: Vec<DashboardAlertAffectedItem>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct DashboardAlertSummaries {
    pub resource: DashboardAlertSummary,
    pub offline: DashboardAlertSummary,
    pub latency_loss: DashboardAlertSummary,
    pub traffic: DashboardAlertSummary,
    pub return_route: DashboardAlertSummary,
    pub billing: DashboardAlertSummary,
}

fn same_dashboard_day(tz: chrono_tz::Tz, left: DateTime<Utc>, right: DateTime<Utc>) -> bool {
    timeutil::same_day_in(tz, left, right)
}

fn set_dashboard_latest(
    summary: &mut DashboardAlertSummary,
    title: String,
    node_name: String,
    node_uuid: String,
    task_id: u64,
    task_name: String,
    occurred_at: DateTime<Utc>,
) {
    if occurred_at.timestamp() == 0 && occurred_at.timestamp_subsec_nanos() == 0 {
        return;
    }
    if let Some(ref cur) = summary.latest_alert {
        if let Some(cur_at) = cur.occurred_at {
            if occurred_at <= cur_at {
                return;
            }
        }
    }
    summary.latest_alert = Some(DashboardAlertLatest {
        title,
        node_name,
        node_uuid,
        task_id,
        task_name,
        occurred_at: Some(occurred_at),
        due_at: None,
    });
}

fn dashboard_resource_value(
    report: &v2::Report,
    client: &Client,
    metric_name: &str,
) -> Option<f64> {
    let pct = |used: i64, total: i64| -> Option<f64> {
        if total <= 0 {
            None
        } else {
            Some((used as f64) / (total as f64) * 100.0)
        }
    };
    match metric_name.trim().to_ascii_lowercase().as_str() {
        "cpu" => Some(report.cpu.usage),
        "gpu" => report.gpu.as_ref().map(|g| g.average_usage),
        "ram" => {
            let total = if report.ram.total > 0 {
                report.ram.total
            } else {
                client.mem_total
            };
            pct(report.ram.used, total)
        }
        "swap" => {
            let total = if report.swap.total > 0 {
                report.swap.total
            } else {
                client.swap_total
            };
            pct(report.swap.used, total)
        }
        "disk" => {
            let total = if report.disk.total > 0 {
                report.disk.total
            } else {
                client.disk_total
            };
            pct(report.disk.used, total)
        }
        "load" => Some(report.load.load1),
        "net_in" | "netin" => Some((report.network.down as f64) * 8.0 / 1_000_000.0),
        "net_out" | "netout" => Some((report.network.up as f64) * 8.0 / 1_000_000.0),
        _ => None,
    }
}

fn build_dashboard_resource_alerts(
    state: &AppState,
    client_by_id: &HashMap<String, Client>,
    reports: &HashMap<String, v2::Report>,
) -> DashboardAlertSummary {
    let rules = match notification::get_all_load_notifications(&state.db) {
        Ok(r) => r,
        Err(e) => {
            return DashboardAlertSummary {
                error: e,
                ..Default::default()
            };
        }
    };
    let mut result = DashboardAlertSummary::default();
    let mut affected = HashSet::new();
    for rule in rules {
        for client_id in &rule.clients {
            let (Some(report), Some(client)) =
                (reports.get(client_id), client_by_id.get(client_id))
            else {
                continue;
            };
            let Some(val) = dashboard_resource_value(report, client, &rule.metric) else {
                continue;
            };
            if val < rule.threshold as f64 {
                continue;
            }
            let title = if rule.name.trim().is_empty() {
                rule.metric.trim().to_ascii_uppercase()
            } else {
                rule.name.trim().to_string()
            };
            if affected.insert(client_id.clone()) {
                result.items.push(DashboardAlertAffectedItem {
                    kind: "resource".to_string(),
                    title: title.clone(),
                    node_uuid: client_id.clone(),
                    node_name: client.name.clone(),
                    task_id: 0,
                    task_name: String::new(),
                    occurred_at: None,
                    due_at: None,
                });
            }
            set_dashboard_latest(
                &mut result,
                title,
                client.name.clone(),
                client_id.clone(),
                0,
                String::new(),
                report.updated_at,
            );
        }
    }
    result.current = result.items.len();
    result.affected_nodes = affected.len();
    result
}

fn build_dashboard_offline_alerts(
    state: &AppState,
    client_by_id: &HashMap<String, Client>,
    now: DateTime<Utc>,
) -> DashboardAlertSummary {
    let rows = match notification::list_offline_notifications(&state.db) {
        Ok(r) => r,
        Err(e) => {
            return DashboardAlertSummary {
                error: e,
                ..Default::default()
            };
        }
    };
    let tz = load_dashboard_timezone(state);
    let online: HashSet<String> = state.agent_hub.get_all_online_uuids().into_iter().collect();
    let mut result = DashboardAlertSummary::default();
    for noti in rows {
        if !noti.enable {
            continue;
        }
        let Some(client) = client_by_id.get(&noti.client) else {
            continue;
        };
        if online.contains(&noti.client) {
            if let Some(last) = noti.last_notified {
                if same_dashboard_day(tz, last, now) {
                    result.recovered_today += 1;
                }
            }
            continue;
        }
        result.current += 1;
        result.affected_nodes += 1;
        result.items.push(DashboardAlertAffectedItem {
            kind: "offline".to_string(),
            title: "offline".to_string(),
            node_uuid: noti.client.clone(),
            node_name: client.name.clone(),
            task_id: 0,
            task_name: String::new(),
            occurred_at: None,
            due_at: None,
        });
        if let Some(last) = noti.last_notified {
            set_dashboard_latest(
                &mut result,
                "offline".to_string(),
                client.name.clone(),
                noti.client.clone(),
                0,
                String::new(),
                last,
            );
        }
    }
    result
}

fn build_dashboard_latency_alerts(
    state: &AppState,
    client_by_id: &HashMap<String, Client>,
    now: DateTime<Utc>,
) -> DashboardAlertSummary {
    let rows = match notification::list_ping_loss_notifications(&state.db) {
        Ok(r) => r,
        Err(e) => {
            return DashboardAlertSummary {
                error: e,
                ..Default::default()
            };
        }
    };
    let task_names: HashMap<u64, String> = state
        .ping_tasks
        .get_all_ping_tasks()
        .unwrap_or_default()
        .into_iter()
        .map(|t| (t.id, t.name))
        .collect();

    let tz = load_dashboard_timezone(state);
    let mut result = DashboardAlertSummary::default();
    let mut affected = HashSet::new();
    for noti in rows {
        if !noti.enable {
            continue;
        }
        let node_name = noti
            .client_info
            .as_ref()
            .map(|c| c.name.clone())
            .or_else(|| client_by_id.get(&noti.client).map(|c| c.name.clone()))
            .unwrap_or_default();
        let task_name = noti
            .task
            .as_ref()
            .map(|t| t.name.clone())
            .or_else(|| task_names.get(&noti.task_id).cloned())
            .unwrap_or_default();

        if noti.loss_enabled && noti.alert_active {
            result.current += 1;
            affected.insert(noti.client.clone());
            result.items.push(DashboardAlertAffectedItem {
                kind: "latency_loss".to_string(),
                title: "丢包异常".to_string(),
                node_uuid: noti.client.clone(),
                node_name: node_name.clone(),
                task_id: noti.task_id,
                task_name: task_name.clone(),
                occurred_at: None,
                due_at: None,
            });
            if let Some(last) = noti.last_notified {
                set_dashboard_latest(
                    &mut result,
                    "丢包异常".to_string(),
                    node_name.clone(),
                    noti.client.clone(),
                    noti.task_id,
                    task_name.clone(),
                    last,
                );
            }
        } else if noti.loss_enabled {
            if let Some(last) = noti.last_notified {
                if same_dashboard_day(tz, last, now) {
                    result.recovered_today += 1;
                }
            }
        }

        if noti.latency_alerting() {
            let title = if noti.normalized_latency_alert_state() == LATENCY_ALERT_LOW {
                "延迟过低".to_string()
            } else {
                "延迟过高".to_string()
            };
            result.current += 1;
            affected.insert(noti.client.clone());
            result.items.push(DashboardAlertAffectedItem {
                kind: "latency_loss".to_string(),
                title: title.clone(),
                node_uuid: noti.client.clone(),
                node_name: node_name.clone(),
                task_id: noti.task_id,
                task_name: task_name.clone(),
                occurred_at: None,
                due_at: None,
            });
            if let Some(last) = noti.latency_last_notified {
                set_dashboard_latest(
                    &mut result,
                    title,
                    node_name,
                    noti.client.clone(),
                    noti.task_id,
                    task_name,
                    last,
                );
            }
        } else if noti.latency_enabled {
            if let Some(last) = noti.latency_last_notified {
                if same_dashboard_day(tz, last, now) {
                    result.recovered_today += 1;
                }
            }
        }
    }
    result.affected_nodes = affected.len();
    result
}

async fn build_dashboard_traffic_alerts(
    state: &AppState,
    client_list: &[Client],
    reports: &HashMap<String, v2::Report>,
    now: DateTime<Utc>,
) -> DashboardAlertSummary {
    let enabled = state
        .config
        .get_as::<bool>(config::NOTIFICATION_ENABLED_KEY, Some(true))
        .unwrap_or(true);
    let threshold = state
        .config
        .get_as::<f64>(config::TRAFFIC_LIMIT_PERCENTAGE_KEY, Some(80.0))
        .unwrap_or(80.0);
    if !enabled || threshold <= 0.0 {
        return DashboardAlertSummary::default();
    }
    let (calibrated, unavailable) = match state
        .traffic_ledger
        .current_calibrated_cycle_state(&state.metrics, now)
        .await
    {
        Ok(v) => v,
        Err(e) => {
            return DashboardAlertSummary {
                error: e,
                ..Default::default()
            };
        }
    };
    let mut result = DashboardAlertSummary::default();
    for client in client_list {
        if unavailable.contains(&client.uuid) {
            continue;
        }
        let Some(report) = reports.get(&client.uuid) else {
            continue;
        };
        let (limit, limit_type) = clients::effective_traffic_limit(client.clone(), now);
        if limit <= 0 {
            continue;
        }
        let usage = calibrated.get(&client.uuid).copied().unwrap_or(Usage {
            up: report.network.total_up,
            down: report.network.total_down,
        });
        let used = billable_usage(&limit_type, usage.up, usage.down);
        let pct = (used as f64) / (limit as f64) * 100.0;
        if pct < threshold {
            continue;
        }
        result.current += 1;
        result.affected_nodes += 1;
        let title = format!("{pct:.0}%");
        result.items.push(DashboardAlertAffectedItem {
            kind: "traffic".to_string(),
            title: title.clone(),
            node_uuid: client.uuid.clone(),
            node_name: client.name.clone(),
            task_id: 0,
            task_name: String::new(),
            occurred_at: None,
            due_at: None,
        });
        set_dashboard_latest(
            &mut result,
            title,
            client.name.clone(),
            client.uuid.clone(),
            0,
            String::new(),
            report.updated_at,
        );
    }
    result
}

fn build_dashboard_return_route_alerts(
    state: &AppState,
    client_by_id: &HashMap<String, Client>,
    now: DateTime<Utc>,
) -> DashboardAlertSummary {
    let summary = match state.return_route.get_summary() {
        Ok(s) => s,
        Err(e) => {
            return DashboardAlertSummary {
                error: e,
                ..Default::default()
            };
        }
    };
    let mut result = DashboardAlertSummary {
        current: summary.switched as usize,
        ..Default::default()
    };
    match state.db.with_conn(|conn| {
        let affected_nodes: i64 = conn.query_row(
            "SELECT COUNT(DISTINCT t.client)
             FROM return_route_statuses s
             JOIN return_route_tasks t ON t.id = s.task_id
             WHERE t.enabled = 1 AND s.state = 'switched'",
            [],
            |r| r.get(0),
        )?;
        let mut stmt = conn.prepare(
            "SELECT t.id, t.client, t.name
             FROM return_route_tasks t
             JOIN return_route_statuses s ON s.task_id = t.id
             WHERE t.enabled = 1 AND s.state = 'switched'
             ORDER BY t.id ASC",
        )?;
        let rows: Vec<(u64, String, String)> = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)? as u64,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                ))
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok((affected_nodes.max(0) as usize, rows))
    }) {
        Ok((affected_nodes, switched_rows)) => {
            result.affected_nodes = affected_nodes;
            for (tid, client_id, task_name) in switched_rows {
                let node_name = client_by_id
                    .get(&client_id)
                    .map(|c| c.name.clone())
                    .unwrap_or_default();
                result.items.push(DashboardAlertAffectedItem {
                    kind: "return_route".to_string(),
                    title: task_name.clone(),
                    node_uuid: client_id,
                    node_name,
                    task_id: tid,
                    task_name,
                    occurred_at: None,
                    due_at: None,
                });
            }
            result.current = result.items.len();
        }
        Err(e) => result.error = e,
    }

    let tz = load_dashboard_timezone(state);
    let day_start = timeutil::day_start_utc_in(tz, now);
    let day_end = timeutil::add_days_in(tz, day_start, 1);
    match state.return_route.query_events(ReturnRouteEventQuery {
        page: 1,
        page_size: 1,
        kind: "recovery".to_string(),
        start: Some(day_start),
        end: Some(day_end),
        ..Default::default()
    }) {
        Ok(rec) => result.recovered_today = rec.total.max(0) as usize,
        Err(e) if result.error.is_empty() => result.error = e,
        _ => {}
    }

    match state.return_route.query_events(ReturnRouteEventQuery {
        page: 1,
        page_size: 1,
        kind: "switch".to_string(),
        ..Default::default()
    }) {
        Ok(latest) => {
            if let Some(ev) = latest.events.into_iter().next() {
                result.latest_alert = Some(DashboardAlertLatest {
                    title: format!("{} -> {}", ev.event.from_line, ev.event.to_line)
                        .trim()
                        .to_string(),
                    node_name: ev.node_name,
                    node_uuid: ev.event.client,
                    task_id: ev.event.task_id,
                    task_name: ev.event.task_name,
                    occurred_at: Some(ev.event.occurred_at),
                    due_at: None,
                });
            }
        }
        Err(e) if result.error.is_empty() => result.error = e,
        _ => {}
    }

    result
}

fn dashboard_billing_alert_title(exp: DateTime<Utc>, now: DateTime<Utc>) -> String {
    let hours = exp.signed_duration_since(now).num_seconds() as f64 / 3600.0;
    if hours < 0.0 {
        format!("expired {} days", ((-hours) / 24.0).ceil() as i64)
    } else {
        format!("{} days left", (hours / 24.0).ceil() as i64)
    }
}

fn build_dashboard_billing_alerts(
    state: &AppState,
    client_list: &[Client],
    now: DateTime<Utc>,
) -> DashboardAlertSummary {
    let enabled = state
        .config
        .get_as::<bool>(config::EXPIRE_NOTIFICATION_ENABLED_KEY, Some(true))
        .unwrap_or(true);
    let lead_days = state
        .config
        .get_as::<i32>(config::EXPIRE_NOTIFICATION_LEAD_DAYS_KEY, Some(7))
        .unwrap_or(7);
    if !enabled || lead_days < 0 {
        return DashboardAlertSummary::default();
    }
    let deadline = now + ChronoDuration::days(lead_days as i64);
    let mut result = DashboardAlertSummary::default();
    let mut nearest: Option<&Client> = None;
    for client in client_list {
        let Some(exp) = client.expired_at else {
            continue;
        };
        if exp > deadline {
            continue;
        }
        result.current += 1;
        result.affected_nodes += 1;
        let title = dashboard_billing_alert_title(exp, now);
        result.items.push(DashboardAlertAffectedItem {
            kind: "billing".to_string(),
            title,
            node_uuid: client.uuid.clone(),
            node_name: client.name.clone(),
            task_id: 0,
            task_name: String::new(),
            occurred_at: None,
            due_at: Some(exp),
        });
        if nearest
            .and_then(|n| n.expired_at)
            .map(|n_exp| exp < n_exp)
            .unwrap_or(true)
        {
            nearest = Some(client);
        }
    }
    result.items.sort_by(|a, b| a.due_at.cmp(&b.due_at));
    if let Some(n) = nearest {
        if let Some(exp) = n.expired_at {
            result.latest_alert = Some(DashboardAlertLatest {
                title: dashboard_billing_alert_title(exp, now),
                node_name: n.name.clone(),
                node_uuid: n.uuid.clone(),
                task_id: 0,
                task_name: String::new(),
                occurred_at: None,
                due_at: Some(exp),
            });
        }
    }
    result
}

pub async fn build_dashboard_alerts(
    state: &AppState,
    client_list: &[Client],
    now: DateTime<Utc>,
) -> DashboardAlertSummaries {
    let client_by_id: HashMap<String, Client> = client_list
        .iter()
        .map(|c| (c.uuid.clone(), c.clone()))
        .collect();
    let reports = state.agent_hub.get_latest_reports();
    DashboardAlertSummaries {
        resource: build_dashboard_resource_alerts(state, &client_by_id, &reports),
        offline: build_dashboard_offline_alerts(state, &client_by_id, now),
        latency_loss: build_dashboard_latency_alerts(state, &client_by_id, now),
        traffic: build_dashboard_traffic_alerts(state, client_list, &reports, now).await,
        return_route: build_dashboard_return_route_alerts(state, &client_by_id, now),
        billing: build_dashboard_billing_alerts(state, client_list, now),
    }
}

pub async fn build_dashboard_alert_items(
    state: &AppState,
    kind: &str,
    now: DateTime<Utc>,
) -> Result<Vec<DashboardAlertAffectedItem>, String> {
    let client_list = state.clients.get_all_client_basic_info()?;
    let client_by_id: HashMap<String, Client> = client_list
        .iter()
        .map(|c| (c.uuid.clone(), c.clone()))
        .collect();
    let reports = state.agent_hub.get_latest_reports();
    let summary = match kind {
        "offline" => build_dashboard_offline_alerts(state, &client_by_id, now),
        "resource" => build_dashboard_resource_alerts(state, &client_by_id, &reports),
        "latency_loss" => build_dashboard_latency_alerts(state, &client_by_id, now),
        "traffic" => build_dashboard_traffic_alerts(state, &client_list, &reports, now).await,
        "return_route" => build_dashboard_return_route_alerts(state, &client_by_id, now),
        "billing" => build_dashboard_billing_alerts(state, &client_list, now),
        _ => return Err("unsupported dashboard alert kind".to_string()),
    };
    if !summary.error.is_empty() {
        return Err(summary.error);
    }
    Ok(summary.items)
}
