use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Datelike, Duration as ChronoDuration, NaiveDate, Timelike, Utc};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::database::auditlog;
use crate::database::clients::{self, DeploymentProfile, DEPLOYMENT_DELIVERY_SENT};
use crate::database::config;
use crate::database::dbcore::DbCore;
use crate::database::metricstore::{
    self, MetricStoreConfig, METRIC_PING_LATENCY, METRIC_PING_LOSS,
};
use crate::database::models::{Client, GpuRecord, PingRecord, Record};
use crate::database::trafficledger::{
    apply_adjustment, apply_hourly_adjustment, billable_usage, shift_cumulative_counter,
    SignedUsage, Usage, DASHBOARD_HISTORY_DAYS,
};
use crate::metric::{
    ceil_standard_interval, AggregatePoint, AggregateQuery, Aggregation, Definition, Driver, Order,
    PingDistribution, Query as MetricQuery, SeriesSummary,
};
use crate::protocol::v2;
use crate::rpc::{
    ContextMeta, JsonRpcError, JsonRpcRequest, MethodMeta, ParamMeta, INTERNAL_ERROR,
    INVALID_PARAMS, INVALID_REQUEST, ROLE_ADMIN, UNAUTHENTICATED,
};
use crate::utils::{expiry, selfupdate, timeutil, trafficreset};
use crate::web::jsonrpc::{
    build_database_status, deny_api_key, load_dashboard_timezone, DatabaseStatusResponse,
};
use crate::web::public_ui;
use crate::web::state::AppState;

const DEFAULT_METRIC_QUERY_POINTS: usize = 500;
const CLOUDFLARED_STOP_CONFIRM_TEXT: &str = "STOP CLOUDFLARED";
const DASHBOARD_TODAY_CACHE_TTL_SECS: i64 = 120;

fn is_admin(meta: &ContextMeta) -> bool {
    meta.principal.has_role(ROLE_ADMIN)
}

fn first_non_empty<'a>(vals: &[&'a str]) -> String {
    for v in vals {
        let t = v.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    String::new()
}

// --- Lightweight read-only PingTask loader (full CRUD lands in Batch S3) ---

#[derive(Debug, Clone)]
struct PingTaskInfo {
    id: u64,
    name: String,
    clients: Vec<String>,
    default_on: bool,
    task_type: String,
    interval: i32,
}

impl PingTaskInfo {
    fn applies_to_client(&self, uuid: &str) -> bool {
        if uuid.is_empty() {
            return false;
        }
        self.clients.iter().any(|c| c == uuid)
    }
}

fn load_all_ping_tasks(db: &DbCore) -> Result<Vec<PingTaskInfo>, String> {
    db.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT id, weight, name, clients, all_clients, type, interval
             FROM ping_tasks ORDER BY weight ASC, id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let raw_clients: String = r.get::<_, Option<String>>(3)?.unwrap_or_default();
            let clients_vec: Vec<String> =
                serde_json::from_str(&raw_clients).unwrap_or_default();
            Ok(PingTaskInfo {
                id: r.get::<_, i64>(0)?.max(0) as u64,
                name: r.get::<_, String>(2).unwrap_or_default(),
                clients: clients_vec,
                default_on: r.get::<_, i64>(4).unwrap_or(0) != 0,
                task_type: r.get::<_, String>(5).unwrap_or_default(),
                interval: r.get::<_, i32>(6).unwrap_or(60),
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    })
}

fn ping_tasks_by_string_id(list: &[PingTaskInfo]) -> HashMap<String, PingTaskInfo> {
    let mut map = HashMap::with_capacity(list.len());
    for t in list {
        map.insert(t.id.to_string(), t.clone());
    }
    map
}

fn filter_ping_records_by_assignments(
    recs: Vec<PingRecord>,
    task_map: &HashMap<String, PingTaskInfo>,
) -> Vec<PingRecord> {
    recs.into_iter()
        .filter(|r| {
            if let Some(t) = task_map.get(&r.task_id.to_string()) {
                t.applies_to_client(&r.client)
            } else {
                false
            }
        })
        .collect()
}

// --- Register ALL S2 RPC2 Methods ---

pub fn register_s2_methods(state: &Arc<AppState>) {
    let rpc = &state.rpc;

    // 1. common:getNodes
    {
        let st = Arc::clone(state);
        let _ = rpc.register(
            "common:getNodes",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_common_get_nodes(&st, &meta, &req) })
            }),
            MethodMeta {
                name: "common:getNodes".into(),
                summary: "Get all nodes".into(),
                description: String::new(),
                params: vec![ParamMeta {
                    name: "uuid".into(),
                    r#type: "string".into(),
                    required: false,
                    description: "Specify the UUID of the node".into(),
                }],
                returns: "Client | { [uuid]: Client }".into(),
            },
        );
    }

    // 2. common:getNodesLatestStatus
    {
        let st = Arc::clone(state);
        let _ = rpc.register(
            "common:getNodesLatestStatus",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_common_get_nodes_latest_status(&st, &meta, &req).await })
            }),
            MethodMeta {
                name: "common:getNodesLatestStatus".into(),
                summary: "Get latest status reports (single node or map).".into(),
                description: String::new(),
                params: vec![
                    ParamMeta {
                        name: "uuid".into(),
                        r#type: "string".into(),
                        required: false,
                        description: "Specify the UUID of the node (optional)".into(),
                    },
                    ParamMeta {
                        name: "uuids".into(),
                        r#type: "string[]".into(),
                        required: false,
                        description: "Specify multiple UUIDs (array) to get subset".into(),
                    },
                ],
                returns: "Record | { [uuid]: Record }".into(),
            },
        );
    }

    // 3. common:getNodeRecentStatus
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            "common",
            "getNodeRecentStatus",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_common_get_node_recent_status(&st, &meta, &req).await })
            }),
            "Get recent status records for a node",
        );
    }

    // 4. common:getRecords
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            "common",
            "getRecords",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_common_get_records(&st, &meta, &req).await })
            }),
            "Get historical load or ping records",
        );
    }

    // 5. public:getNodesInformation
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            "public",
            "getNodesInformation",
            Arc::new(move |meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_public_get_nodes_information(&st, &meta) })
            }),
            "List visible nodes (basic info)",
        );
    }

    // 6. public:getClientRecentRecords
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            "public",
            "getClientRecentRecords",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_public_get_client_recent_records(&st, &meta, &req).await })
            }),
            "Get a client's recent records",
        );
    }

    // 7. public:getRecordsByUUID
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            "public",
            "getRecordsByUUID",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_public_get_records_by_uuid(&st, &meta, &req).await })
            }),
            "Get load records for a client",
        );
    }

    // 8. public:getPingRecords
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            "public",
            "getPingRecords",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_public_get_ping_records(&st, &meta, &req).await })
            }),
            "Get ping records",
        );
    }

    // 9. public:listMetricDefinitions
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            "public",
            "listMetricDefinitions",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_list_metric_definitions(&st).await })
            }),
            "List public metric definitions",
        );
    }

    // 10. public:queryMetrics
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            "public",
            "queryMetrics",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_public_query_metrics(&st, &meta, &req).await })
            }),
            "Query metric points",
        );
    }

    // 11. public:getPingMetricStats
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            "public",
            "getPingMetricStats",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_public_get_ping_metric_stats(&st, &meta, &req).await })
            }),
            "Get ping metric statistics",
        );
    }

    // --- Admin Client Management ---

    // 12. admin:addClient
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "addClient",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_add_client(&st, &meta, &req) })
            }),
            "Create a new client",
        );
    }

    // 13. admin:editClient
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "editClient",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_edit_client(&st, &meta, &req) })
            }),
            "Edit a client (partial update)",
        );
    }

    // 14. admin:removeClient
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "removeClient",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_remove_client(&st, &meta, &req) })
            }),
            "Delete a client",
        );
    }

    // 15. admin:getClient
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getClient",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_get_client(&st, &req) })
            }),
            "Get a client by UUID",
        );
    }

    // 16. admin:listClients
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "listClients",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_list_clients(&st, &req) })
            }),
            "List all clients (basic info)",
        );
    }

    // 17. admin:getClientToken (sensitive)
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getClientToken",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_get_client_token(&st, &meta, &req) })
            }),
            "Get a client's token by UUID",
        );
        rpc.mark_sensitive("admin:getClientToken");
    }

    // 18. admin:rotateClientToken (sensitive)
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "rotateClientToken",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_rotate_client_token(&st, &meta, &req) })
            }),
            "Rotate a client token with a transition period",
        );
        rpc.mark_sensitive("admin:rotateClientToken");
    }

    // 19. admin:orderClients
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "orderClients",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_order_clients(&st, &meta, &req) })
            }),
            "Reorder clients (map of uuid->weight)",
        );
    }

    // 20. admin:getClientDeploymentProfile
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getClientDeploymentProfile",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_get_deployment_profile(&st, &req) })
            }),
            "Get a client's saved deployment profile",
        );
    }

    // 21. admin:saveClientDeploymentProfile
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "saveClientDeploymentProfile",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_save_deployment_profile(&st, &meta, &req) })
            }),
            "Save a client's deployment profile and dispatch runtime-safe settings",
        );
    }

    // 22. admin:clearRecords & admin:clearAllRecords
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "clearRecords",
            Arc::new(move |meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    st.metrics
                        .delete_all_records()
                        .await
                        .map_err(|e| {
                            JsonRpcError::new(
                                INTERNAL_ERROR,
                                format!("Failed to delete Record: {e}"),
                                None,
                            )
                        })?;
                    auditlog::event(
                        &st.db,
                        &meta.remote_ip,
                        &meta.user_uuid,
                        "warn",
                        "audit.records_clear",
                        None,
                    );
                    Ok(Value::Null)
                })
            }),
            "Delete all load records",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "clearAllRecords",
            Arc::new(move |meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    st.metrics
                        .delete_all_records()
                        .await
                        .map_err(|e| {
                            JsonRpcError::new(
                                INTERNAL_ERROR,
                                format!("Failed to delete load records: {e}"),
                                None,
                            )
                        })?;
                    st.metrics
                        .delete_all_ping_records()
                        .await
                        .map_err(|e| {
                            JsonRpcError::new(
                                INTERNAL_ERROR,
                                format!("Failed to delete ping records: {e}"),
                                None,
                            )
                        })?;
                    auditlog::event(
                        &st.db,
                        &meta.remote_ip,
                        &meta.user_uuid,
                        "info",
                        "audit.records_clear_all",
                        None,
                    );
                    Ok(Value::Null)
                })
            }),
            "Delete all load and ping records",
        );
    }

    // --- Admin Dashboard ---

    // 23. admin:getDashboard
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getDashboard",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_get_dashboard(&st, &req).await })
            }),
            "Get the cached administration dashboard summary",
        );
    }

    // 24. admin:getDashboardCharts
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getDashboardCharts",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_get_dashboard_charts(&st, &req).await })
            }),
            "Get cached administration dashboard chart data",
        );
    }

    // 25. admin:getDashboardAlertItems
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getDashboardAlertItems",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_get_dashboard_alert_items(&st, &req).await })
            }),
            "List currently affected dashboard alert targets",
        );
    }

    // 26. admin:getClientTrafficDaily
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getClientTrafficDaily",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_get_client_traffic_daily(&st, &req).await })
            }),
            "Get one client's dashboard daily traffic ledger",
        );
    }

    // 27. admin:getDashboardTrafficDay
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getDashboardTrafficDay",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_get_dashboard_traffic_day(&st, &req).await })
            }),
            "List per-server traffic for one dashboard day",
        );
    }

    // --- Admin Metrics & Migration ---

    // 28. admin:listMetricDefinitions
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "listMetricDefinitions",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_list_metric_definitions(&st).await })
            }),
            "List metric definitions and retention policies",
        );
    }

    // 29. admin:updateMetricDefinition
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "updateMetricDefinition",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_update_metric_definition(&st, &meta, &req).await })
            }),
            "Update a metric definition",
        );
    }

    // 30. admin:getMetricMigrationStatus / start / cancel
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getMetricMigrationStatus",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let p = st.metrics.get_store_migration_progress();
                    let status = if p.status.is_empty() {
                        "idle".to_string()
                    } else {
                        p.status.clone()
                    };
                    Ok(json!({
                        "status": status,
                        "is_running": st.metrics.is_store_migration_running(),
                        "source_driver": p.source_driver,
                        "source_dsn": p.source_dsn,
                        "target_driver": p.target_driver,
                        "target_dsn": p.target_dsn,
                        "total_metrics": p.total_metrics,
                        "metrics_done": p.metrics_done,
                        "current_metric": p.current_metric,
                        "migrated_points": p.migrated_points,
                        "start_time": p.start_time,
                        "end_time": p.end_time,
                        "error": p.error,
                    }))
                })
            }),
            "Get metrics store migration status (SQLite -> MySQL/PostgreSQL)",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "startMetricMigration",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let source_driver = req
                        .get_param_str("source_driver")
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                    let source_dsn = req
                        .get_param_str("source_dsn")
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                    st.metrics
                        .start_store_migration(&source_driver, &source_dsn)
                        .await
                        .map_err(|e| JsonRpcError::new(INVALID_REQUEST, e, None))?;
                    auditlog::event(
                        &st.db,
                        &meta.remote_ip,
                        &meta.user_uuid,
                        "info",
                        "audit.metric_start_migration",
                        None,
                    );
                    Ok(json!({
                        "status": "started",
                        "message": "Metrics store migration started in background",
                    }))
                })
            }),
            "Start migrating metrics data from source SQLite to the current MySQL/PostgreSQL target",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "cancelMetricMigration",
            Arc::new(move |meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    st.metrics
                        .cancel_store_migration()
                        .await
                        .map_err(|e| JsonRpcError::new(INVALID_REQUEST, e, None))?;
                    auditlog::event(
                        &st.db,
                        &meta.remote_ip,
                        &meta.user_uuid,
                        "warn",
                        "audit.metric_cancel_migration",
                        None,
                    );
                    Ok(json!({
                        "status": "canceled",
                        "message": "Metrics store migration canceled. It can be safely restarted.",
                    }))
                })
            }),
            "Cancel the currently running metrics store migration",
        );
    }

    // --- Admin GeoIP, Cloudflared, Self-Update ---

    // 31. admin:testGeoip
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "testGeoip",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_test_geoip(&st, &meta, &req).await })
            }),
            "Test GeoIP lookup",
        );
    }

    // 32. admin:getCloudflaredStatus / start / stop / removeToken
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getCloudflaredStatus",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    Ok(serde_json::to_value(st.cloudflared.status()).unwrap_or(Value::Null))
                })
            }),
            "Get cloudflared tunnel status",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "startCloudflared",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    deny_api_key(&meta)?;
                    let token = req
                        .get_param_str("token")
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                    if !token.is_empty() {
                        st.cloudflared.save_token(&token).map_err(|e| {
                            JsonRpcError::new(
                                INTERNAL_ERROR,
                                format!("Failed to save Cloudflare Tunnel token: {e}"),
                                None,
                            )
                        })?;
                    }
                    st.cloudflared
                        .start(&token)
                        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
                    auditlog::event(
                        &st.db,
                        &meta.remote_ip,
                        &meta.user_uuid,
                        "warn",
                        "audit.cloudflare_start",
                        None,
                    );
                    Ok(serde_json::to_value(st.cloudflared.status()).unwrap_or(Value::Null))
                })
            }),
            "Start cloudflared tunnel",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "stopCloudflared",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_stop_cloudflared(&st, &meta, &req).await })
            }),
            "Stop cloudflared tunnel",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "removeCloudflaredToken",
            Arc::new(move |meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    deny_api_key(&meta)?;
                    st.cloudflared.remove_token().map_err(|e| {
                        JsonRpcError::new(
                            INVALID_PARAMS,
                            format!("Failed to remove Cloudflare Tunnel token: {e}"),
                            None,
                        )
                    })?;
                    auditlog::event(
                        &st.db,
                        &meta.remote_ip,
                        &meta.user_uuid,
                        "warn",
                        "audit.cloudflare_token_remove",
                        None,
                    );
                    Ok(serde_json::to_value(st.cloudflared.status()).unwrap_or(Value::Null))
                })
            }),
            "Remove cloudflared tunnel token",
        );
    }

    // 33. admin:getSelfUpdateStatus / startSelfUpdate
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getSelfUpdateStatus",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let cap = resolve_self_update_capability(&st);
                    Ok(serde_json::to_value(cap).unwrap_or(Value::Null))
                })
            }),
            "Return Linux self-update capability and the latest transaction result",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "startSelfUpdate",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_admin_start_self_update(&st, &meta, &req).await })
            }),
            "Download, verify and schedule an atomic Linux update",
        );
    }
}

// --- ThemeNode & Common Handlers ---

#[derive(Debug, Clone, Serialize)]
struct ThemeNode {
    #[serde(skip_serializing_if = "String::is_empty")]
    uuid: String,
    name: String,
    cpu_name: String,
    virtualization: String,
    arch: String,
    cpu_cores: i32,
    cpu_physical_cores: i32,
    os: String,
    kernel_version: String,
    gpu_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    ipv4: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    ipv6: String,
    region: String,
    region_override: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    public_remark: String,
    mem_total: i64,
    swap_total: i64,
    disk_total: i64,
    weight: i32,
    price: f64,
    billing_cycle: i32,
    auto_renewal: bool,
    currency: String,
    expired_at: Option<DateTime<Utc>>,
    expiry_timezone: String,
    group: String,
    tags: String,
    bandwidth: String,
    hidden: bool,
    traffic_limit: i64,
    traffic_limit_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    traffic_reset_day: Option<i32>,
    #[serde(skip_serializing_if = "String::is_empty")]
    traffic_reset_time: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    traffic_reset_timezone: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    traffic_reset_at: String,
    effective_traffic_limit: i64,
    effective_traffic_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    remaining_value: Option<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    remaining_value_currency: String,
}

fn apply_theme_traffic_compatibility(nodes: &mut [Client]) {
    for node in nodes.iter_mut() {
        let limit = if node.effective_traffic_limit == 0 && node.traffic_limit > 0 {
            node.traffic_limit
        } else {
            node.effective_traffic_limit
        };
        let type_name = if node.effective_traffic_type.is_empty() {
            node.traffic_limit_type.clone()
        } else {
            node.effective_traffic_type.clone()
        };
        node.traffic_limit = limit;
        node.traffic_limit_type = type_name;
    }
}

fn redact_guest_client(mut node: Client, send_ip_addr: bool) -> Client {
    if send_ip_addr {
        if !node.ipv4.is_empty() {
            let first = node.ipv4.split('.').next().unwrap_or("");
            node.ipv4 = format!("{first}.*.*.*");
        }
        if !node.ipv6.is_empty() {
            let first = node.ipv6.split(':').next().unwrap_or("");
            node.ipv6 = format!("{first}:*:*:*:*:*:*:*");
        }
    } else {
        node.ipv4.clear();
        node.ipv6.clear();
    }
    node
}

fn theme_traffic_reset_day(node: &Client, now: DateTime<Utc>) -> Option<i32> {
    if !trafficreset::enabled(node.traffic_reset_day) {
        return node.traffic_reset_day;
    }
    let sched = trafficreset::Schedule::from_fields(
        node.traffic_reset_day,
        &node.traffic_reset_time,
        &node.traffic_reset_timezone,
    );
    match sched.next(now) {
        Some(next) => {
            let bj = next.with_timezone(&timeutil::beijing_offset());
            Some(bj.day() as i32)
        }
        None => node.traffic_reset_day,
    }
}

fn to_theme_node(node: Client, now: DateTime<Utc>) -> ThemeNode {
    let sched = trafficreset::Schedule::from_fields(
        node.traffic_reset_day,
        &node.traffic_reset_time,
        &node.traffic_reset_timezone,
    );
    let (reset_time, reset_tz, reset_at) = if sched.active() {
        (
            trafficreset::format_clock(sched.hour, sched.minute, sched.second),
            sched.timezone.clone(),
            sched.format_next(now),
        )
    } else {
        (String::new(), String::new(), String::new())
    };
    let expiry_tz = expiry::normalize_timezone(&node.expiry_timezone)
        .unwrap_or_else(|_| expiry::DEFAULT_TIMEZONE.to_string());
    let reset_day = theme_traffic_reset_day(&node, now);
    ThemeNode {
        uuid: node.uuid,
        name: node.name,
        cpu_name: node.cpu_name,
        virtualization: node.virtualization,
        arch: node.arch,
        cpu_cores: node.cpu_cores,
        cpu_physical_cores: node.cpu_physical_cores,
        os: node.os,
        kernel_version: node.kernel_version,
        gpu_name: node.gpu_name,
        ipv4: node.ipv4,
        ipv6: node.ipv6,
        region: node.region,
        region_override: node.region_override,
        public_remark: node.public_remark,
        mem_total: node.mem_total,
        swap_total: node.swap_total,
        disk_total: node.disk_total,
        weight: node.weight,
        price: node.price,
        billing_cycle: node.billing_cycle,
        auto_renewal: node.auto_renewal,
        currency: node.currency,
        expired_at: node.expired_at,
        expiry_timezone: expiry_tz,
        group: node.group,
        tags: node.tags,
        bandwidth: node.bandwidth,
        hidden: node.hidden,
        traffic_limit: node.traffic_limit,
        traffic_limit_type: node.traffic_limit_type,
        traffic_reset_day: reset_day,
        traffic_reset_time: reset_time,
        traffic_reset_timezone: reset_tz,
        traffic_reset_at: reset_at,
        effective_traffic_limit: node.effective_traffic_limit,
        effective_traffic_type: node.effective_traffic_type,
        remaining_value: None,
        remaining_value_currency: String::new(),
    }
}

fn handle_common_get_nodes(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let target_uuid = req.get_param_str_or_pos("uuid", 0).unwrap_or_default();
    let mut cinfo = state.clients.get_all_client_basic_info().map_err(|e| {
        JsonRpcError::new(INTERNAL_ERROR, "Failed to get client info", Some(json!(e)))
    })?;
    apply_theme_traffic_compatibility(&mut cinfo);
    let admin = is_admin(meta);
    let send_ip = state
        .config
        .get_bool_no_write(config::SEND_IP_ADDR_TO_GUEST_KEY, false);
    let now = Utc::now();
    let remaining_map = state
        .billing
        .remaining_by_client(Some(now))
        .unwrap_or_default();
    let nodes: Vec<ThemeNode> = cinfo
        .into_iter()
        .filter(|n| admin || !n.hidden)
        .map(|n| {
            let redacted = if admin {
                n
            } else {
                redact_guest_client(n, send_ip)
            };
            let mut dto = to_theme_node(redacted, now);
            if let Some(rem) = remaining_map.get(&dto.uuid) {
                let val = rem.value.trim();
                if !val.is_empty() {
                    dto.remaining_value = Some(val.to_string());
                    dto.remaining_value_currency = rem.currency.trim().to_string();
                }
            }
            dto
        })
        .collect();

    if !target_uuid.is_empty() {
        let Some(node) = nodes.into_iter().find(|n| n.uuid == target_uuid) else {
            return Err(JsonRpcError::new(
                INVALID_PARAMS,
                "Node not found",
                Some(json!(target_uuid)),
            ));
        };
        return Ok(serde_json::to_value(node).unwrap_or(Value::Null));
    }

    let mut out = Map::with_capacity(nodes.len());
    for n in nodes {
        let key = n.uuid.clone();
        out.insert(key, serde_json::to_value(n).unwrap_or(Value::Null));
    }
    Ok(Value::Object(out))
}

#[derive(Debug, Clone, Serialize)]
struct PingStatDto {
    name: String,
    latest: f64,
    avg: f64,
    tail: f64,
    loss: f64,
    min: f64,
    max: f64,
}

async fn load_latest_ping_stats_for_node(
    state: &AppState,
    uuid: &str,
    ping_tasks: &[PingTaskInfo],
) -> HashMap<String, PingStatDto> {
    if uuid.is_empty() {
        return HashMap::new();
    }
    let assigned: Vec<&PingTaskInfo> = ping_tasks
        .iter()
        .filter(|t| t.applies_to_client(uuid))
        .collect();
    if assigned.is_empty() {
        return HashMap::new();
    }
    let end = Utc::now();
    let start = end - ChronoDuration::hours(1);
    let recs = match state.metrics.get_ping_records(uuid, -1, start, end).await {
        Ok(r) if !r.is_empty() => r,
        _ => return HashMap::new(),
    };
    let mut grouped: HashMap<u64, Vec<&PingRecord>> = HashMap::new();
    for r in &recs {
        if assigned.iter().any(|t| t.id == r.task_id) {
            grouped.entry(r.task_id).or_default().push(r);
        }
    }
    let mut result = HashMap::new();
    for t in assigned {
        let Some(records) = grouped.get(&t.id) else {
            continue;
        };
        if records.is_empty() {
            continue;
        }
        let mut latest = -1.0f64;
        let mut latest_ts: Option<DateTime<Utc>> = None;
        let mut values = Vec::with_capacity(records.len());
        let mut sum = 0.0f64;
        let mut valid = 0usize;
        let mut total = 0usize;
        let mut loss_count = 0usize;
        let mut min_lat = 0.0f64;
        let mut max_lat = 0.0f64;
        for r in records {
            total += 1;
            if r.value < 0.0 {
                loss_count += 1;
                continue;
            }
            values.push(r.value);
            sum += r.value;
            valid += 1;
            if min_lat == 0.0 || r.value < min_lat {
                min_lat = r.value;
            }
            if r.value > max_lat {
                max_lat = r.value;
            }
            if latest_ts.map(|ts| r.time > ts).unwrap_or(true) {
                latest_ts = Some(r.time);
                latest = r.value;
            }
        }
        let avg = if valid > 0 {
            metricstore::round_latency_ms(sum / valid as f64)
        } else {
            0.0
        };
        let (p50, p99) = if !values.is_empty() {
            values.sort_by(|a, b| a.total_cmp(b));
            (
                metricstore::round_latency_ms(linear_percentile(&values, 0.50)),
                metricstore::round_latency_ms(linear_percentile(&values, 0.99)),
            )
        } else {
            (0.0, 0.0)
        };
        let tail = if p50 > 0.0 && p99 >= p50 {
            (p99 - p50) / p50
        } else {
            0.0
        };
        let loss = if total > 0 {
            loss_count as f64 / total as f64 * 100.0
        } else {
            0.0
        };
        result.insert(
            t.id.to_string(),
            PingStatDto {
                name: t.name.clone(),
                latest: metricstore::round_latency_ms(latest),
                avg,
                tail,
                loss,
                min: metricstore::round_latency_ms(min_lat),
                max: metricstore::round_latency_ms(max_lat),
            },
        );
    }
    result
}

fn linear_percentile(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    if pct <= 0.0 {
        return sorted[0];
    }
    if pct >= 1.0 {
        return sorted[sorted.len() - 1];
    }
    let pos = (sorted.len() - 1) as f64 * pct;
    let lo = pos.floor() as usize;
    let hi = pos.ceil() as usize;
    if lo == hi {
        return sorted[lo];
    }
    sorted[lo] + (sorted[hi] - sorted[lo]) * (pos - lo as f64)
}

async fn handle_common_get_nodes_latest_status(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Params {
        uuid: String,
        uuids: Vec<String>,
        compact: bool,
        online_only: bool,
    }
    let params: Params =
        serde_json::from_value(req.params.clone().unwrap_or(json!({}))).unwrap_or_default();

    let admin = is_admin(meta);
    let mut online_uuids = state.agent_hub.get_all_online_uuids();
    if params.online_only {
        if !admin {
            let hidden = hidden_client_set(state)?;
            online_uuids.retain(|id| !hidden.contains(id));
        }
        return Ok(json!({ "online": online_uuids }));
    }

    let mut latest = state.agent_hub.get_latest_reports();
    let calibrated = state
        .traffic_ledger
        .current_calibrated_cycle_usages(&state.metrics, Utc::now())
        .await
        .unwrap_or_default();
    let online_set: HashSet<String> = online_uuids.into_iter().collect();

    if !admin {
        let hidden = hidden_client_set(state)?;
        latest.retain(|uuid, _| !hidden.contains(uuid));
    }

    if !params.uuid.is_empty() && !latest.contains_key(&params.uuid) {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "Node not found",
            Some(json!(params.uuid)),
        ));
    }

    let ping_tasks = if !params.compact {
        load_all_ping_tasks(&state.db).unwrap_or_default()
    } else {
        Vec::new()
    };

    #[derive(Serialize)]
    struct RecordLike {
        client: String,
        time: DateTime<Utc>,
        cpu: f32,
        gpu: f32,
        #[serde(skip_serializing_if = "is_zero_i32")]
        gpu_count: i32,
        #[serde(skip_serializing_if = "is_zero_f64")]
        gpu_average_usage: f64,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        gpu_detailed_info: Vec<v2::GpuDeviceInfo>,
        ram: i64,
        ram_total: i64,
        swap: i64,
        swap_total: i64,
        load: f32,
        load5: f32,
        load15: f32,
        temp: f32,
        disk: i64,
        disk_total: i64,
        net_in: i64,
        net_out: i64,
        net_total_up: i64,
        net_total_down: i64,
        process: i32,
        connections: i32,
        connections_udp: i32,
        online: bool,
        uptime: i64,
        ping: Option<HashMap<String, PingStatDto>>,
    }

    let build_one = |uuid: String, rep: &v2::Report, ping: Option<HashMap<String, PingStatDto>>| {
        let (total_up, total_down) = if let Some(u) = calibrated.get(&uuid) {
            (u.up, u.down)
        } else {
            (rep.network.total_up, rep.network.total_down)
        };
        let (gpu, gpu_count, gpu_avg, gpu_detail) = if let Some(ref g) = rep.gpu {
            (
                g.average_usage as f32,
                g.count,
                g.average_usage,
                g.detailed_info.clone(),
            )
        } else {
            (0.0, 0, 0.0, Vec::new())
        };
        RecordLike {
            online: online_set.contains(&uuid),
            client: uuid,
            time: rep.updated_at,
            cpu: rep.cpu.usage as f32,
            gpu,
            gpu_count,
            gpu_average_usage: gpu_avg,
            gpu_detailed_info: gpu_detail,
            ram: rep.ram.used,
            ram_total: rep.ram.total,
            swap: rep.swap.used,
            swap_total: rep.swap.total,
            load: rep.load.load1 as f32,
            load5: rep.load.load5 as f32,
            load15: rep.load.load15 as f32,
            temp: 0.0,
            disk: rep.disk.used,
            disk_total: rep.disk.total,
            net_in: rep.network.down,
            net_out: rep.network.up,
            net_total_up: total_up,
            net_total_down: total_down,
            process: rep.process,
            connections: rep.connections.tcp + rep.connections.udp,
            connections_udp: rep.connections.udp,
            uptime: rep.uptime,
            ping,
        }
    };

    if !params.uuid.is_empty() {
        let rep = &latest[&params.uuid];
        let ping = if params.compact {
            None
        } else {
            Some(load_latest_ping_stats_for_node(state, &params.uuid, &ping_tasks).await)
        };
        let rl = build_one(params.uuid, rep, ping);
        return Ok(serde_json::to_value(rl).unwrap_or(Value::Null));
    }

    let filter_set: HashSet<String> = params.uuids.into_iter().collect();
    let mut resp_map = Map::new();
    for (uuid, rep) in &latest {
        if !filter_set.is_empty() && !filter_set.contains(uuid) {
            continue;
        }
        let ping = if params.compact {
            None
        } else {
            Some(load_latest_ping_stats_for_node(state, uuid, &ping_tasks).await)
        };
        let rl = build_one(uuid.clone(), rep, ping);
        resp_map.insert(uuid.clone(), serde_json::to_value(rl).unwrap_or(Value::Null));
    }
    Ok(Value::Object(resp_map))
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

fn is_zero_f64(v: &f64) -> bool {
    *v == 0.0
}

fn hidden_client_set(state: &AppState) -> Result<HashSet<String>, JsonRpcError> {
    let all = state.clients.get_all_client_basic_info().map_err(|e| {
        JsonRpcError::new(INTERNAL_ERROR, "Failed to get client info", Some(json!(e)))
    })?;
    Ok(all
        .into_iter()
        .filter(|c| c.hidden)
        .map(|c| c.uuid)
        .collect())
}

fn is_hidden_client(state: &AppState, uuid: &str) -> Result<bool, JsonRpcError> {
    use rusqlite::OptionalExtension;
    state
        .db
        .with_conn(|conn| {
            let hidden: Option<i64> = conn
                .query_row(
                    "SELECT COALESCE(hidden, 0) FROM clients WHERE uuid = ?1 LIMIT 1",
                    params![uuid],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(hidden.unwrap_or(0) != 0)
        })
        .map_err(|e| {
            JsonRpcError::new(
                INTERNAL_ERROR,
                format!("Failed to check client visibility: {e}"),
                None,
            )
        })
}

async fn calibrated_usage_for_client(state: &AppState, uuid: &str) -> Option<Usage> {
    let map = state
        .traffic_ledger
        .current_calibrated_cycle_usages(&state.metrics, Utc::now())
        .await
        .ok()?;
    map.get(uuid).copied()
}

async fn handle_common_get_node_recent_status(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let uuid = req.get_param_str("uuid").unwrap_or_default();
    if uuid.is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "UUID is required",
            req.params.clone(),
        ));
    }
    if !is_admin(meta) && is_hidden_client(state, &uuid)? {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "UUID is required",
            req.params.clone(),
        ));
    }
    let mut reports = state.agent_hub.get_recent_reports(&uuid);
    if !reports.is_empty() {
        if let Some(usage) = calibrated_usage_for_client(state, &uuid).await {
            let newest_up = reports[reports.len() - 1].network.total_up;
            let newest_down = reports[reports.len() - 1].network.total_down;
            for r in &mut reports {
                r.network.total_up = shift_cumulative_counter(r.network.total_up, newest_up, usage.up);
                r.network.total_down =
                    shift_cumulative_counter(r.network.total_down, newest_down, usage.down);
            }
        }
    }

    let records: Vec<Value> = reports
        .into_iter()
        .map(|r| {
            let gpu = r.gpu.as_ref().map(|g| g.average_usage as f32).unwrap_or(0.0);
            json!({
                "client": uuid,
                "time": r.updated_at,
                "cpu": r.cpu.usage as f32,
                "gpu": gpu,
                "ram": r.ram.used,
                "ram_total": r.ram.total,
                "swap": r.swap.used,
                "swap_total": r.swap.total,
                "load": r.load.load1 as f32,
                "temp": 0.0f32,
                "disk": r.disk.used,
                "disk_total": r.disk.total,
                "net_in": r.network.down,
                "net_out": r.network.up,
                "net_total_up": r.network.total_up,
                "net_total_down": r.network.total_down,
                "process": r.process,
                "connections": r.connections.tcp + r.connections.udp,
                "connections_udp": r.connections.udp,
            })
        })
        .collect();
    Ok(json!({
        "count": records.len(),
        "records": records,
    }))
}

// --- common:getRecords & downsampling helpers ---

fn allocate_targets<K: Eq + std::hash::Hash + Clone>(
    groups: &[(K, usize)],
    max_total: i64,
) -> HashMap<K, usize> {
    let mut result = HashMap::with_capacity(groups.len());
    if max_total < 0 {
        for (k, len) in groups {
            result.insert(k.clone(), *len);
        }
        return result;
    }
    let max_u = max_total as usize;
    let total: usize = groups.iter().map(|(_, l)| *l).sum();
    if total <= max_u {
        for (k, len) in groups {
            result.insert(k.clone(), *len);
        }
        return result;
    }
    let mut remainders: Vec<(usize, f64)> = Vec::with_capacity(groups.len());
    let mut sum_targets = 0usize;
    for (i, (k, len)) in groups.iter().enumerate() {
        if *len == 0 {
            result.insert(k.clone(), 0);
            continue;
        }
        let raw = (*len as f64) * (max_u as f64) / (total as f64);
        let t = (raw.floor() as usize).min(*len);
        result.insert(k.clone(), t);
        sum_targets += t;
        remainders.push((i, raw - t as f64));
    }
    if sum_targets < max_u {
        let mut need = max_u - sum_targets;
        remainders.sort_by(|a, b| b.1.total_cmp(&a.1));
        for (idx, _) in &remainders {
            if need == 0 {
                break;
            }
            let (ref k, len) = groups[*idx];
            if let Some(cur) = result.get_mut(k) {
                if *cur < len {
                    *cur += 1;
                    need -= 1;
                }
            }
        }
    } else if sum_targets > max_u {
        let mut over = sum_targets - max_u;
        remainders.sort_by(|a, b| a.1.total_cmp(&b.1));
        for (idx, _) in &remainders {
            if over == 0 {
                break;
            }
            let (ref k, _) = groups[*idx];
            if let Some(cur) = result.get_mut(k) {
                if *cur > 0 {
                    *cur -= 1;
                    over -= 1;
                }
            }
        }
    }
    result
}

fn sample_evenly<T: Clone>(items: &[T], k: usize) -> Vec<T> {
    let n = items.len();
    if k == 0 || n == 0 {
        return Vec::new();
    }
    if k >= n {
        return items.to_vec();
    }
    if k == 1 {
        return vec![items[n - 1].clone()];
    }
    let mut out = Vec::with_capacity(k);
    for i in 0..k {
        let idx = ((i as f64) * ((n - 1) as f64) / ((k - 1) as f64)).round() as usize;
        out.push(items[idx.min(n - 1)].clone());
    }
    out
}

#[derive(Debug, Clone, Serialize)]
struct FlatLoadRecord {
    client: String,
    time: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cpu: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gpu: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ram: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ram_total: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    swap: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    swap_total: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    load: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    temp: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    disk: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    disk_total: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    net_in: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    net_out: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    net_total_up: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    net_total_down: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    process: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    connections: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    connections_udp: Option<i32>,
}

fn project_flat_records(recs: &[Record], load_type: &str) -> Vec<FlatLoadRecord> {
    recs.iter()
        .map(|r| {
            let mut fr = FlatLoadRecord {
                client: r.client.clone(),
                time: r.time,
                cpu: None,
                gpu: None,
                ram: None,
                ram_total: None,
                swap: None,
                swap_total: None,
                load: None,
                temp: None,
                disk: None,
                disk_total: None,
                net_in: None,
                net_out: None,
                net_total_up: None,
                net_total_down: None,
                process: None,
                connections: None,
                connections_udp: None,
            };
            match load_type {
                "cpu" => fr.cpu = Some(r.cpu),
                "gpu" => fr.gpu = Some(r.gpu),
                "ram" => {
                    fr.ram = Some(r.ram);
                    fr.ram_total = Some(r.ram_total);
                }
                "swap" => {
                    fr.swap = Some(r.swap);
                    fr.swap_total = Some(r.swap_total);
                }
                "load" => fr.load = Some(r.load),
                "temp" => fr.temp = Some(r.temp),
                "disk" => {
                    fr.disk = Some(r.disk);
                    fr.disk_total = Some(r.disk_total);
                }
                "network" => {
                    fr.net_in = Some(r.net_in);
                    fr.net_out = Some(r.net_out);
                    fr.net_total_up = Some(r.net_total_up);
                    fr.net_total_down = Some(r.net_total_down);
                }
                "process" => fr.process = Some(r.process),
                "connections" => {
                    fr.connections = Some(r.connections);
                    fr.connections_udp = Some(r.connections_udp);
                }
                _ => fr.cpu = Some(r.cpu),
            }
            fr
        })
        .collect()
}

async fn handle_common_get_records(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Params {
        #[serde(rename = "type")]
        record_type: String,
        uuid: String,
        hours: i64,
        start: Option<DateTime<Utc>>,
        end: Option<DateTime<Utc>>,
        load_type: String,
        task_id: i64,
        #[serde(rename = "maxCount")]
        max_count: i64,
    }
    let mut params: Params =
        serde_json::from_value(req.params.clone().unwrap_or(json!({}))).map_err(|e| {
            JsonRpcError::new(INVALID_PARAMS, format!("Invalid request body: {e}"), None)
        })?;
    if params.record_type.is_empty() {
        params.record_type = "load".to_string();
    }

    let (start_time, end_time) = if params.start.is_some() || params.end.is_some() {
        let end = params.end.unwrap_or_else(Utc::now);
        let start = params.start.unwrap_or_else(|| end - ChronoDuration::hours(1));
        (start, end)
    } else {
        let hours = if params.hours <= 0 { 1 } else { params.hours };
        let end = Utc::now();
        (end - ChronoDuration::hours(hours), end)
    };

    let admin = is_admin(meta);
    let hidden = if !admin {
        let h = hidden_client_set(state)?;
        if !params.uuid.is_empty() && h.contains(&params.uuid) {
            return Err(JsonRpcError::new(
                INVALID_PARAMS,
                "UUID not found",
                Some(json!(params.uuid)),
            ));
        }
        h
    } else {
        HashSet::new()
    };

    match params.record_type.as_str() {
        "load" => {
            let max_count = if params.max_count == 0 {
                4000
            } else {
                params.max_count
            };
            let query_max = if !admin && params.uuid.is_empty() || max_count < 0 {
                0usize
            } else {
                max_count as usize
            };
            let mut recs = if !params.uuid.is_empty() {
                state
                    .metrics
                    .get_records_by_client_and_time_for_load_type_max_points(
                        &params.uuid,
                        start_time,
                        end_time,
                        &params.load_type,
                        query_max,
                    )
                    .await
            } else {
                state
                    .metrics
                    .get_records_by_time_for_load_type_max_points(
                        start_time,
                        end_time,
                        &params.load_type,
                        query_max,
                    )
                    .await
            }
            .map_err(|e| {
                JsonRpcError::new(INTERNAL_ERROR, "Failed to fetch records", Some(json!(e)))
            })?;

            if !admin {
                recs.retain(|r| !hidden.contains(&r.client));
            }

            if !params.load_type.is_empty() && params.load_type != "all" {
                let items = project_flat_records(&recs, &params.load_type);
                let mut grouped: HashMap<String, Vec<FlatLoadRecord>> = HashMap::new();
                for it in items {
                    grouped.entry(it.client.clone()).or_default().push(it);
                }
                let mut total = 0usize;
                let mut meta_groups = Vec::with_capacity(grouped.len());
                for (name, arr) in grouped.iter_mut() {
                    arr.sort_by_key(|r| r.time);
                    total += arr.len();
                    meta_groups.push((name.clone(), arr.len()));
                }
                if max_count != -1 && total > max_count as usize {
                    let targets = allocate_targets(&meta_groups, max_count);
                    total = 0;
                    for (name, k) in targets {
                        if let Some(arr) = grouped.get_mut(&name) {
                            *arr = sample_evenly(arr, k);
                            total += arr.len();
                        }
                    }
                }
                Ok(json!({
                    "count": total,
                    "records": grouped,
                    "load_type": params.load_type,
                    "from": start_time,
                    "to": end_time,
                }))
            } else {
                let mut grouped: HashMap<String, Vec<Record>> = HashMap::new();
                for r in recs {
                    grouped.entry(r.client.clone()).or_default().push(r);
                }
                let mut total = 0usize;
                let mut meta_groups = Vec::with_capacity(grouped.len());
                for (name, arr) in grouped.iter_mut() {
                    arr.sort_by_key(|r| r.time);
                    total += arr.len();
                    meta_groups.push((name.clone(), arr.len()));
                }
                if max_count != -1 && total > max_count as usize {
                    let targets = allocate_targets(&meta_groups, max_count);
                    total = 0;
                    for (name, k) in targets {
                        if let Some(arr) = grouped.get_mut(&name) {
                            *arr = sample_evenly(arr, k);
                            total += arr.len();
                        }
                    }
                }
                Ok(json!({
                    "count": total,
                    "records": grouped,
                    "from": start_time,
                    "to": end_time,
                }))
            }
        }
        "ping" => {
            let task_id = if params.task_id == 0 {
                -1
            } else {
                params.task_id
            };
            let mut recs = state
                .metrics
                .get_ping_records(&params.uuid, task_id, start_time, end_time)
                .await
                .map_err(|e| {
                    JsonRpcError::new(
                        INTERNAL_ERROR,
                        "Failed to fetch ping records",
                        Some(json!(e)),
                    )
                })?;
            let ping_tasks = load_all_ping_tasks(&state.db).unwrap_or_default();
            let task_map = ping_tasks_by_string_id(&ping_tasks);
            recs = filter_ping_records_by_assignments(recs, &task_map);
            if !admin {
                recs.retain(|r| r.client.is_empty() || !hidden.contains(&r.client));
            }
            let max_count = if params.max_count == 0 {
                4000
            } else {
                params.max_count
            };
            Ok(build_ping_records_response(
                &recs,
                &ping_tasks,
                &params.uuid,
                task_id,
                Some((start_time, end_time)),
                max_count,
                true,
            ))
        }
        other => Err(JsonRpcError::new(
            INVALID_PARAMS,
            "Invalid type, expected 'load' or 'ping'",
            Some(json!(other)),
        )),
    }
}

fn build_ping_records_response(
    recs: &[PingRecord],
    ping_tasks: &[PingTaskInfo],
    filter_uuid: &str,
    task_id: i64,
    from_to: Option<(DateTime<Utc>, DateTime<Utc>)>,
    max_count: i64,
    include_p50_p99: bool,
) -> Value {
    #[derive(Clone, Serialize)]
    struct RecItem {
        #[serde(skip_serializing_if = "is_zero_u64")]
        task_id: u64,
        time: DateTime<Utc>,
        value: f64,
        #[serde(skip_serializing_if = "String::is_empty")]
        client: String,
    }
    fn is_zero_u64(v: &u64) -> bool {
        *v == 0
    }

    let mut client_stats: HashMap<String, (usize, usize, f64, f64)> = HashMap::new();
    let mut records_out: Vec<RecItem> = Vec::with_capacity(recs.len());
    for r in recs {
        let entry = client_stats
            .entry(r.client.clone())
            .or_insert((0, 0, 0.0, 0.0));
        entry.0 += 1;
        if r.value < 0.0 {
            entry.1 += 1;
        } else {
            if entry.2 == 0.0 || r.value < entry.2 {
                entry.2 = r.value;
            }
            if r.value > entry.3 {
                entry.3 = r.value;
            }
        }
        records_out.push(RecItem {
            task_id: r.task_id,
            time: r.time,
            value: r.value,
            client: r.client.clone(),
        });
    }

    let basic_info: Vec<Value> = client_stats
        .into_iter()
        .map(|(client, (total, loss, min_v, max_v))| {
            let loss_pct = if total > 0 {
                loss as f64 / total as f64 * 100.0
            } else {
                0.0
            };
            json!({
                "client": client,
                "loss": loss_pct,
                "min": min_v,
                "max": max_v,
            })
        })
        .collect();

    let mut tasks_out: Vec<Value> = Vec::new();
    for t in ping_tasks {
        if task_id != -1 && t.id != task_id as u64 {
            continue;
        }
        if !filter_uuid.is_empty() && !t.applies_to_client(filter_uuid) {
            continue;
        }
        let mut total = 0usize;
        let mut loss_count = 0usize;
        let mut valid = 0usize;
        let mut sum = 0.0f64;
        let mut min_lat = 0.0f64;
        let mut max_lat = 0.0f64;
        let mut latest_val = -1.0f64;
        let mut latest_ts: Option<DateTime<Utc>> = None;
        let mut latencies = Vec::new();
        for r in recs {
            if r.task_id != t.id {
                continue;
            }
            if !filter_uuid.is_empty() && r.client != filter_uuid {
                continue;
            }
            total += 1;
            if r.value < 0.0 {
                loss_count += 1;
                continue;
            }
            valid += 1;
            sum += r.value;
            latencies.push(r.value);
            if min_lat == 0.0 || r.value < min_lat {
                min_lat = r.value;
            }
            if r.value > max_lat {
                max_lat = r.value;
            }
            if latest_ts.map(|ts| r.time > ts).unwrap_or(true) {
                latest_ts = Some(r.time);
                latest_val = r.value;
            }
        }
        let loss_rate = if total > 0 {
            loss_count as f64 / total as f64 * 100.0
        } else {
            0.0
        };
        let avg = if valid > 0 {
            metricstore::round_latency_ms(sum / valid as f64)
        } else {
            0.0
        };
        let mut obj = Map::new();
        obj.insert("id".into(), json!(t.id));
        obj.insert("name".into(), json!(t.name));
        obj.insert("type".into(), json!(t.task_type));
        obj.insert("interval".into(), json!(t.interval));
        obj.insert("default_on".into(), json!(t.default_on));
        obj.insert("loss".into(), json!(loss_rate));
        obj.insert("min".into(), json!(metricstore::round_latency_ms(min_lat)));
        obj.insert("max".into(), json!(metricstore::round_latency_ms(max_lat)));
        obj.insert("avg".into(), json!(avg));
        obj.insert("total".into(), json!(total));
        if include_p50_p99 {
            let (p50, p99) = if !latencies.is_empty() {
                latencies.sort_by(|a, b| a.total_cmp(b));
                (
                    metricstore::round_latency_ms(linear_percentile(&latencies, 0.50)),
                    metricstore::round_latency_ms(linear_percentile(&latencies, 0.99)),
                )
            } else {
                (0.0, 0.0)
            };
            let ratio = if p50 > 0.0 && p99 >= p50 {
                (p99 - p50) / p50.clamp(10.0, 50.0)
            } else {
                0.0
            };
            obj.insert(
                "latest".into(),
                json!(metricstore::round_latency_ms(latest_val)),
            );
            obj.insert("p50".into(), json!(p50));
            obj.insert("p99".into(), json!(p99));
            obj.insert("p99_p50_ratio".into(), json!(ratio));
        }
        if filter_uuid.is_empty() && task_id != -1 {
            obj.insert("clients".into(), json!(t.clients));
        }
        tasks_out.push(Value::Object(obj));
    }

    if max_count > 0 && records_out.len() > max_count as usize {
        let mut task_groups: HashMap<u64, Vec<RecItem>> = HashMap::new();
        for r in records_out {
            task_groups.entry(r.task_id).or_default().push(r);
        }
        let mut meta_groups = Vec::with_capacity(task_groups.len());
        for (tid, arr) in task_groups.iter_mut() {
            arr.sort_by_key(|r| r.time);
            meta_groups.push((*tid, arr.len()));
        }
        let targets = allocate_targets(&meta_groups, max_count);
        let mut downsampled = Vec::with_capacity(max_count as usize);
        for (tid, arr) in task_groups {
            let k = targets.get(&tid).copied().unwrap_or(0);
            downsampled.extend(sample_evenly(&arr, k));
        }
        records_out = downsampled;
    }
    records_out.sort_by_key(|r| r.time);

    let mut out = Map::new();
    out.insert("count".into(), json!(records_out.len()));
    if !basic_info.is_empty() {
        out.insert("basic_info".into(), json!(basic_info));
    }
    out.insert("records".into(), json!(records_out));
    if include_p50_p99 || !filter_uuid.is_empty() || task_id != -1 {
        out.insert("tasks".into(), json!(tasks_out));
    }
    if let Some((from, to)) = from_to {
        out.insert("from".into(), json!(from));
        out.insert("to".into(), json!(to));
    }
    Value::Object(out)
}

// --- Public Handlers ---

fn handle_public_get_nodes_information(
    state: &AppState,
    meta: &ContextMeta,
) -> Result<Value, JsonRpcError> {
    let mut list = state.clients.get_all_client_basic_info().map_err(|e| {
        JsonRpcError::new(
            INTERNAL_ERROR,
            format!("Failed to retrieve client information: {e}"),
            None,
        )
    })?;
    apply_theme_traffic_compatibility(&mut list);
    let admin = is_admin(meta);
    let out: Vec<Value> = list
        .into_iter()
        .filter(|c| admin || !c.hidden)
        .map(|mut c| {
            c.ipv4.clear();
            c.ipv6.clear();
            c.remark.clear();
            c.version.clear();
            c.token.clear();
            let mut val = serde_json::to_value(c).unwrap_or(Value::Null);
            if let Some(m) = val.as_object_mut() {
                m.remove("mcp_full");
                m.remove("mcp_full_version");
                m.remove("firewall");
                m.remove("firewall_version");
            }
            val
        })
        .collect();
    Ok(Value::Array(out))
}

async fn handle_public_get_client_recent_records(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let uuid = req.get_param_str("uuid").unwrap_or_default();
    if uuid.is_empty() {
        return Err(JsonRpcError::new(INVALID_PARAMS, "UUID is required", None));
    }
    if !is_admin(meta) && is_hidden_client(state, &uuid)? {
        return Err(JsonRpcError::new(INVALID_PARAMS, "UUID is required", None));
    }
    let mut reports = state.agent_hub.get_recent_reports(&uuid);
    if !reports.is_empty() {
        if let Some(usage) = calibrated_usage_for_client(state, &uuid).await {
            let newest_up = reports[reports.len() - 1].network.total_up;
            let newest_down = reports[reports.len() - 1].network.total_down;
            for r in &mut reports {
                r.network.total_up = shift_cumulative_counter(r.network.total_up, newest_up, usage.up);
                r.network.total_down =
                    shift_cumulative_counter(r.network.total_down, newest_down, usage.down);
            }
        }
    }
    Ok(serde_json::to_value(reports).unwrap_or_else(|_| json!([])))
}

async fn handle_public_get_records_by_uuid(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let uuid = req.get_param_str("uuid").unwrap_or_default();
    let load_type = req.get_param_str("load_type").unwrap_or_default();
    let hours_raw = req
        .get_param_str("hours")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "4".to_string());
    if !is_admin(meta) && !uuid.is_empty() && is_hidden_client(state, &uuid)? {
        return Err(JsonRpcError::new(INVALID_PARAMS, "UUID is required", None));
    }
    if uuid.is_empty() {
        return Err(JsonRpcError::new(INVALID_PARAMS, "UUID is required", None));
    }
    let hours_int: i64 = hours_raw
        .parse()
        .map_err(|_| JsonRpcError::new(INVALID_PARAMS, "Invalid hours parameter", None))?;
    let valid_types = [
        "cpu",
        "gpu",
        "ram",
        "swap",
        "load",
        "temp",
        "disk",
        "network",
        "process",
        "connections",
        "all",
        "",
    ];
    if !valid_types.contains(&load_type.as_str()) {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "Invalid load_type parameter",
            None,
        ));
    }
    let now = Utc::now();
    let start = now - ChronoDuration::hours(hours_int);
    let mut client_records = state
        .metrics
        .get_records_by_client_and_time_for_load_type_max_points(&uuid, start, now, &load_type, 0)
        .await
        .map_err(|e| {
            JsonRpcError::new(INTERNAL_ERROR, format!("Failed to fetch records: {e}"), None)
        })?;

    if !client_records.is_empty() {
        if let Some(usage) = calibrated_usage_for_client(state, &uuid).await {
            let newest_up = client_records[client_records.len() - 1].net_total_up;
            let newest_down = client_records[client_records.len() - 1].net_total_down;
            for r in &mut client_records {
                r.net_total_up = shift_cumulative_counter(r.net_total_up, newest_up, usage.up);
                r.net_total_down =
                    shift_cumulative_counter(r.net_total_down, newest_down, usage.down);
            }
        }
    }

    let mut response = if !load_type.is_empty() && load_type != "all" {
        let filtered = filter_public_records_by_load_type(&client_records, &load_type);
        let count = filtered.len();
        json!({
            "records": filtered,
            "count": count,
            "load_type": load_type,
        })
    } else {
        json!({
            "records": client_records,
            "count": client_records.len(),
        })
    };

    if load_type.is_empty() || load_type == "all" || load_type == "gpu" {
        let gpu_recs = state
            .metrics
            .get_gpu_records_by_client_and_time(&uuid, start, now)
            .await
            .unwrap_or_default();
        if let Some(obj) = response.as_object_mut() {
            if !gpu_recs.is_empty() {
                let mut devices: HashMap<String, (i32, String, Vec<GpuRecord>)> = HashMap::new();
                for r in gpu_recs {
                    let key = r.device_index.to_string();
                    let entry = devices
                        .entry(key)
                        .or_insert_with(|| (r.device_index, r.device_name.clone(), Vec::new()));
                    entry.2.push(r);
                }
                let mut dev_map = Map::new();
                for (k, (idx, name, recs)) in devices {
                    dev_map.insert(
                        k,
                        json!({
                            "device_index": idx,
                            "device_name": name,
                            "records": recs,
                        }),
                    );
                }
                obj.insert("gpu_devices".into(), Value::Object(dev_map));
                obj.insert("has_gpu_data".into(), json!(true));
            } else {
                obj.insert("has_gpu_data".into(), json!(false));
            }
        }
    }

    Ok(response)
}

fn filter_public_records_by_load_type(recs: &[Record], load_type: &str) -> Vec<Value> {
    recs.iter()
        .map(|r| {
            let mut m = Map::new();
            m.insert("client".into(), json!(r.client));
            m.insert("time".into(), json!(r.time));
            match load_type {
                "cpu" => {
                    m.insert("cpu".into(), json!(r.cpu));
                }
                "gpu" => {
                    m.insert("gpu".into(), json!(r.gpu));
                }
                "ram" => {
                    m.insert("ram".into(), json!(r.ram));
                    m.insert("ram_total".into(), json!(r.ram_total));
                    if r.ram_total > 0 {
                        m.insert(
                            "ram_percent".into(),
                            json!(r.ram as f32 / r.ram_total as f32 * 100.0),
                        );
                    }
                }
                "swap" => {
                    m.insert("swap".into(), json!(r.swap));
                    m.insert("swap_total".into(), json!(r.swap_total));
                    if r.swap_total > 0 {
                        m.insert(
                            "swap_percent".into(),
                            json!(r.swap as f32 / r.swap_total as f32 * 100.0),
                        );
                    }
                }
                "load" => {
                    m.insert("load".into(), json!(r.load));
                }
                "temp" => {
                    m.insert("temp".into(), json!(r.temp));
                }
                "disk" => {
                    m.insert("disk".into(), json!(r.disk));
                    m.insert("disk_total".into(), json!(r.disk_total));
                    if r.disk_total > 0 {
                        m.insert(
                            "disk_percent".into(),
                            json!(r.disk as f32 / r.disk_total as f32 * 100.0),
                        );
                    }
                }
                "network" => {
                    m.insert("net_in".into(), json!(r.net_in));
                    m.insert("net_out".into(), json!(r.net_out));
                    m.insert("net_total_up".into(), json!(r.net_total_up));
                    m.insert("net_total_down".into(), json!(r.net_total_down));
                }
                "process" => {
                    m.insert("process".into(), json!(r.process));
                }
                "connections" => {
                    m.insert("connections".into(), json!(r.connections));
                    m.insert("connections_udp".into(), json!(r.connections_udp));
                    m.insert(
                        "connections_tcp".into(),
                        json!(r.connections - r.connections_udp),
                    );
                }
                _ => {}
            }
            Value::Object(m)
        })
        .collect()
}

async fn handle_public_get_ping_records(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let uuid = req.get_param_str("uuid").unwrap_or_default();
    let task_id_raw = req.get_param_str("task_id").unwrap_or_default();
    let hours_raw = req
        .get_param_str("hours")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "4".to_string());
    if uuid.is_empty() && task_id_raw.is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "UUID or task_id is required",
            None,
        ));
    }
    let admin = is_admin(meta);
    let hidden = if !admin {
        let h = hidden_client_set(state)?;
        if !uuid.is_empty() && h.contains(&uuid) {
            return Ok(json!({ "count": 0, "records": [] }));
        }
        h
    } else {
        HashSet::new()
    };

    let hours_int: i64 = hours_raw.parse().unwrap_or(4);
    let end = Utc::now();
    let start = end - ChronoDuration::hours(hours_int);
    let task_id: i64 = if task_id_raw.is_empty() {
        -1
    } else {
        task_id_raw
            .parse()
            .map_err(|_| JsonRpcError::new(INVALID_PARAMS, "Invalid task_id parameter", None))?
    };

    let mut recs = state
        .metrics
        .get_ping_records(&uuid, task_id, start, end)
        .await
        .map_err(|e| {
            JsonRpcError::new(
                INTERNAL_ERROR,
                format!("Failed to fetch ping records: {e}"),
                None,
            )
        })?;
    let ping_tasks = load_all_ping_tasks(&state.db).unwrap_or_default();
    let task_map = ping_tasks_by_string_id(&ping_tasks);
    recs = filter_ping_records_by_assignments(recs, &task_map);
    if !admin {
        recs.retain(|r| r.client.is_empty() || !hidden.contains(&r.client));
    }
    Ok(build_ping_records_response(
        &recs,
        &ping_tasks,
        &uuid,
        task_id,
        None,
        -1,
        false,
    ))
}

// --- Public & Admin Metric Definitions / Query / Ping Stats ---

fn metric_definition_json(def: &Definition) -> Value {
    let desc_val = {
        let trimmed = def.description.trim();
        if trimmed.is_empty() {
            json!("")
        } else if let Ok(dict) = serde_json::from_str::<BTreeMap<String, String>>(trimmed) {
            if !dict.is_empty() {
                json!(dict)
            } else {
                json!(def.description)
            }
        } else {
            json!(def.description)
        }
    };
    let mut obj = Map::new();
    obj.insert("name".into(), json!(def.name));
    if desc_val != json!("") {
        obj.insert("description".into(), desc_val);
    }
    obj.insert("type".into(), json!(def.r#type.as_str()));
    if !def.unit.is_empty() {
        obj.insert("unit".into(), json!(def.unit));
    }
    obj.insert("retention_days".into(), json!(def.retention_days));
    if !def.metadata.is_empty() {
        obj.insert("metadata".into(), json!(def.metadata));
    }
    obj.insert("created_at".into(), json!(def.created_at));
    obj.insert("updated_at".into(), json!(def.updated_at));
    Value::Object(obj)
}

async fn handle_list_metric_definitions(state: &AppState) -> Result<Value, JsonRpcError> {
    let store = state
        .metrics
        .require_store()
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    let defs = store.list_metrics().await.map_err(|e| {
        JsonRpcError::new(
            INTERNAL_ERROR,
            format!("Failed to list metric definitions: {e}"),
            None,
        )
    })?;
    Ok(Value::Array(defs.iter().map(metric_definition_json).collect()))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct PublicMetricQueryParams {
    metric_key: String,
    metric_keys: Vec<String>,
    metrics: Vec<String>,
    entity_id: String,
    entity_ids: Vec<String>,
    start: Option<DateTime<Utc>>,
    start_time: Option<DateTime<Utc>>,
    end: Option<DateTime<Utc>>,
    end_time: Option<DateTime<Utc>>,
    hours: f64,
    tags: BTreeMap<String, String>,
    downsample: Option<bool>,
    server_downsample: Option<bool>,
    downsample_by_metric: HashMap<String, bool>,
    server_downsample_by_metric: HashMap<String, bool>,
    fill_empty: Option<bool>,
    max_points: i64,
    downsample_points: i64,
    max_points_by_metric: HashMap<String, i64>,
    points_by_metric: HashMap<String, i64>,
    aggregation: String,
    downsample_algorithm: String,
    algorithm: String,
    aggregation_by_metric: HashMap<String, String>,
    downsample_algorithm_by_metric: HashMap<String, String>,
    algorithm_by_metric: HashMap<String, String>,
}

#[derive(Clone, Serialize)]
struct PublicMetricPoint {
    time: DateTime<Utc>,
    value: Option<f64>,
    #[serde(skip_serializing_if = "is_zero_usize")]
    count: usize,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    tags: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    labels: BTreeMap<String, String>,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

#[derive(Clone, Serialize)]
struct PublicMetricSeries {
    metric_key: String,
    entity_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    r#type: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    unit: String,
    #[serde(skip_serializing_if = "is_zero_i32")]
    retention_days: i32,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    tags: BTreeMap<String, String>,
    downsampled: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    downsample_algorithm: String,
    #[serde(skip_serializing_if = "is_false")]
    fill_empty: bool,
    #[serde(skip_serializing_if = "is_zero_usize")]
    max_points: usize,
    #[serde(skip_serializing_if = "is_zero_f64")]
    interval_seconds: f64,
    count: usize,
    points: Vec<PublicMetricPoint>,
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn normalize_string_list(groups: &[&[String]]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for g in groups {
        for item in *g {
            let t = item.trim();
            if t.is_empty() || !seen.insert(t.to_string()) {
                continue;
            }
            out.push(t.to_string());
        }
    }
    out
}

fn public_metric_entity_ids(
    state: &AppState,
    meta: &ContextMeta,
    requested: &[String],
) -> Result<Vec<String>, JsonRpcError> {
    let all = state.clients.get_all_client_basic_info().map_err(|e| {
        JsonRpcError::new(
            INTERNAL_ERROR,
            format!("Failed to retrieve client information: {e}"),
            None,
        )
    })?;
    let admin = is_admin(meta);
    let mut hidden = HashSet::new();
    let mut visible = HashSet::new();
    let mut all_visible = Vec::new();
    for c in all {
        if c.hidden {
            hidden.insert(c.uuid.clone());
        }
        if c.hidden && !admin {
            continue;
        }
        visible.insert(c.uuid.clone());
        all_visible.push(c.uuid);
    }
    if requested.is_empty() {
        return Ok(all_visible);
    }
    let mut out = Vec::with_capacity(requested.len());
    for id in requested {
        if hidden.contains(id) && !admin {
            continue;
        }
        if visible.contains(id) || !hidden.contains(id) {
            out.push(id.clone());
        }
    }
    Ok(out)
}

fn normalize_metric_agg(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "average" | "mean" | "" => "avg".to_string(),
        "std_dev" | "stddev_pop" | "std_dev_pop" => "stddev".to_string(),
        other => other.to_string(),
    }
}

fn metric_downsample_interval(range: ChronoDuration, max_points: usize) -> Duration {
    let mp = if max_points == 0 {
        DEFAULT_METRIC_QUERY_POINTS
    } else {
        max_points
    };
    let nanos = range.num_nanoseconds().unwrap_or(0);
    if nanos <= 0 {
        return Duration::from_secs(1);
    }
    let raw = ((nanos as u128) + (mp as u128) - 1) / (mp as u128);
    let dur = Duration::from_nanos(raw.max(1_000_000_000) as u64);
    ceil_standard_interval(dur)
}

fn public_raw_metric_value(metric_name: &str, value: f64, fill_empty: bool) -> Option<f64> {
    if fill_empty
        && value == -1.0
        && (metric_name == METRIC_PING_LATENCY || metric_name == METRIC_PING_LOSS)
    {
        None
    } else {
        Some(value)
    }
}

fn split_public_metric_series(mut base: PublicMetricSeries) -> Vec<PublicMetricSeries> {
    if base.points.is_empty() {
        base.count = 0;
        return vec![base];
    }
    let mut groups: BTreeMap<BTreeMap<String, String>, Vec<PublicMetricPoint>> = BTreeMap::new();
    for pt in base.points.drain(..) {
        groups.entry(pt.tags.clone()).or_default().push(pt);
    }
    groups
        .into_iter()
        .map(|(tags, points)| {
            let mut item = base.clone();
            item.tags = tags;
            item.count = points.len();
            item.points = points;
            item
        })
        .collect()
}

fn adaptive_fill_public_metric_series(
    mut series: PublicMetricSeries,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> PublicMetricSeries {
    let times: Vec<DateTime<Utc>> = series.points.iter().map(|p| p.time).collect();
    let mut deltas: Vec<i64> = Vec::with_capacity(times.len());
    for i in 1..times.len() {
        let d = (times[i] - times[i - 1]).num_nanoseconds().unwrap_or(0);
        if d > 0 {
            deltas.push(d);
        }
    }
    let mut expected_ns = (series.interval_seconds * 1e9) as i64;
    if deltas.len() >= 2 {
        deltas.sort_unstable();
        let observed = deltas[(deltas.len() - 1) / 4];
        if observed > expected_ns {
            expected_ns = observed;
        }
    }
    if expected_ns > 0 {
        series.interval_seconds = expected_ns as f64 / 1e9;
    }
    let null_pt = |at: DateTime<Utc>, tags: &BTreeMap<String, String>| PublicMetricPoint {
        time: at,
        value: None,
        count: 0,
        tags: tags.clone(),
        labels: BTreeMap::new(),
    };
    let mut filled = Vec::with_capacity(series.points.len() + 2);
    if times.is_empty() || start < times[0] {
        filled.push(null_pt(start, &series.tags));
    }
    for (i, pt) in series.points.iter().enumerate() {
        if i > 0
            && expected_ns > 0
            && series.points[i - 1].value.is_some()
            && pt.value.is_some()
        {
            let delta = (times[i] - times[i - 1]).num_nanoseconds().unwrap_or(0);
            if delta > expected_ns + expected_ns / 2 {
                let gap_t = times[i - 1] + ChronoDuration::nanoseconds(expected_ns);
                filled.push(null_pt(gap_t, &series.tags));
            }
        }
        filled.push(pt.clone());
    }
    if times.is_empty() || times[times.len() - 1] < end {
        filled.push(null_pt(end, &series.tags));
    }
    series.count = filled.len();
    series.points = filled;
    series
}

async fn handle_public_query_metrics(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let params: PublicMetricQueryParams =
        serde_json::from_value(req.params.clone().unwrap_or(json!({}))).map_err(|e| {
            JsonRpcError::new(INVALID_PARAMS, format!("Invalid request body: {e}"), None)
        })?;
    let single_key = if params.metric_key.is_empty() {
        vec![]
    } else {
        vec![params.metric_key.clone()]
    };
    let metric_keys = normalize_string_list(&[&params.metric_keys, &params.metrics, &single_key]);
    if metric_keys.is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "metric_keys is required",
            None,
        ));
    }

    let now = Utc::now();
    let end = params.end.or(params.end_time).unwrap_or(now);
    let hours_dur = if params.hours <= 0.0 {
        ChronoDuration::hours(4)
    } else {
        ChronoDuration::milliseconds((params.hours * 3_600_000.0) as i64)
    };
    let start = params
        .start
        .or(params.start_time)
        .unwrap_or_else(|| end - hours_dur);
    if end <= start {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "end must be after start",
            None,
        ));
    }

    let single_entity = if params.entity_id.is_empty() {
        vec![]
    } else {
        vec![params.entity_id.clone()]
    };
    let req_entities = normalize_string_list(&[&params.entity_ids, &single_entity]);
    let entity_ids = public_metric_entity_ids(state, meta, &req_entities)?;

    let mut default_downsample = true;
    if let Some(d) = params.downsample {
        default_downsample = d;
    }
    if let Some(d) = params.server_downsample {
        default_downsample = d;
    }
    let fill_empty = params.fill_empty.unwrap_or(false);

    let store = state
        .metrics
        .require_store()
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    let defs = store.list_metrics().await.map_err(|e| {
        JsonRpcError::new(
            INTERNAL_ERROR,
            format!("Failed to list metric definitions: {e}"),
            None,
        )
    })?;
    let def_map: HashMap<String, Definition> =
        defs.into_iter().map(|d| (d.name.clone(), d)).collect();

    let mut ping_task_map: HashMap<String, PingTaskInfo> = HashMap::new();
    if metric_keys
        .iter()
        .any(|k| k == METRIC_PING_LATENCY || k == METRIC_PING_LOSS)
    {
        let list = load_all_ping_tasks(&state.db).unwrap_or_default();
        ping_task_map = ping_tasks_by_string_id(&list);
    }

    let mut series_out = Vec::new();
    for metric_key in &metric_keys {
        let Some(def) = def_map.get(metric_key) else {
            return Err(JsonRpcError::new(
                INVALID_PARAMS,
                format!("unknown metric key: {metric_key}"),
                None,
            ));
        };
        let mut mp = if params.max_points != 0 {
            params.max_points
        } else if params.downsample_points != 0 {
            params.downsample_points
        } else {
            DEFAULT_METRIC_QUERY_POINTS as i64
        };
        if let Some(&v) = params.points_by_metric.get(metric_key) {
            mp = v;
        }
        if let Some(&v) = params.max_points_by_metric.get(metric_key) {
            mp = v;
        }
        if mp <= 0 {
            return Err(JsonRpcError::new(
                INVALID_PARAMS,
                format!("max points for {metric_key} must be a positive integer"),
                None,
            ));
        }
        let max_points = mp as usize;

        let mut metric_ds = default_downsample;
        if let Some(&v) = params.downsample_by_metric.get(metric_key) {
            metric_ds = v;
        }
        if let Some(&v) = params.server_downsample_by_metric.get(metric_key) {
            metric_ds = v;
        }

        let raw_alg = first_non_empty(&[
            params
                .aggregation_by_metric
                .get(metric_key)
                .map(String::as_str)
                .unwrap_or(""),
            params
                .downsample_algorithm_by_metric
                .get(metric_key)
                .map(String::as_str)
                .unwrap_or(""),
            params
                .algorithm_by_metric
                .get(metric_key)
                .map(String::as_str)
                .unwrap_or(""),
            &params.aggregation,
            &params.downsample_algorithm,
            &params.algorithm,
        ]);
        let alg_str = normalize_metric_agg(&raw_alg);
        let agg = Aggregation::parse(&alg_str).map_err(|e| {
            JsonRpcError::new(INVALID_PARAMS, format!("Failed to query metrics: {e}"), None)
        })?;

        let interval = if metric_ds {
            let base_iv = metric_downsample_interval(end - start, max_points);
            store
                .compatible_series_interval_for_metric(metric_key, start, now, base_iv)
                .await
        } else {
            Duration::ZERO
        };

        for entity_id in &entity_ids {
            let q = MetricQuery {
                metric_name: metric_key.clone(),
                entity_id: entity_id.clone(),
                start,
                end,
                tags: params.tags.clone(),
                order: Order::Asc,
                limit: 0,
                offset: 0,
            };
            let mut item = PublicMetricSeries {
                metric_key: metric_key.clone(),
                entity_id: entity_id.clone(),
                r#type: def.r#type.as_str().to_string(),
                unit: def.unit.clone(),
                retention_days: def.retention_days,
                tags: params.tags.clone(),
                downsampled: metric_ds,
                downsample_algorithm: if metric_ds {
                    alg_str.clone()
                } else {
                    String::new()
                },
                fill_empty,
                max_points,
                interval_seconds: if metric_ds {
                    interval.as_secs_f64()
                } else {
                    0.0
                },
                count: 0,
                points: Vec::new(),
            };

            if metric_ds {
                let aq = AggregateQuery {
                    query: q,
                    aggregation: agg.clone(),
                    interval,
                    preserve_series: true,
                    omit_tags: false,
                    bucket_limit: 0,
                    bucket_offset: 0,
                };
                let pts = store.series(&aq, now).await.map_err(|e| {
                    JsonRpcError::new(
                        INVALID_PARAMS,
                        format!("Failed to query metrics: {e}"),
                        None,
                    )
                })?;
                item.points = pts
                    .into_iter()
                    .map(|p| PublicMetricPoint {
                        time: p.bucket,
                        value: public_raw_metric_value(&p.metric_name, p.value, fill_empty),
                        count: p.count,
                        tags: p.tags,
                        labels: BTreeMap::new(),
                    })
                    .collect();
            } else {
                let pts = store.query(&q).await.map_err(|e| {
                    JsonRpcError::new(
                        INVALID_PARAMS,
                        format!("Failed to query metrics: {e}"),
                        None,
                    )
                })?;
                item.points = pts
                    .into_iter()
                    .map(|p| PublicMetricPoint {
                        time: p.timestamp,
                        value: public_raw_metric_value(metric_key, p.value, fill_empty),
                        count: 0,
                        tags: p.tags,
                        labels: p.labels,
                    })
                    .collect();
            }

            for mut split in split_public_metric_series(item) {
                if metric_key == METRIC_PING_LATENCY || metric_key == METRIC_PING_LOSS {
                    let Some(tid) = split.tags.get("task_id").map(|s| s.trim()).filter(|s| !s.is_empty()) else {
                        continue;
                    };
                    let Some(t) = ping_task_map.get(tid) else {
                        continue;
                    };
                    if !t.applies_to_client(&split.entity_id) {
                        continue;
                    }
                }
                if fill_empty {
                    split = adaptive_fill_public_metric_series(split, start, end);
                }
                series_out.push(split);
            }
        }
    }

    Ok(json!({
        "start": start,
        "end": end,
        "server_downsample_default": default_downsample,
        "default_points": DEFAULT_METRIC_QUERY_POINTS,
        "series": series_out,
        "count": series_out.len(),
    }))
}

async fn handle_public_get_ping_metric_stats(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Params {
        uuid: String,
        entity_id: String,
        entity_ids: Vec<String>,
        task_id: Option<Value>,
        task_ids: Vec<Value>,
        start: Option<DateTime<Utc>>,
        start_time: Option<DateTime<Utc>>,
        end: Option<DateTime<Utc>>,
        end_time: Option<DateTime<Utc>>,
        hours: f64,
        max_points: i64,
        downsample_points: i64,
    }
    let params: Params =
        serde_json::from_value(req.params.clone().unwrap_or(json!({}))).map_err(|e| {
            JsonRpcError::new(INVALID_PARAMS, format!("Invalid request body: {e}"), None)
        })?;
    let now = Utc::now();
    let end = params.end.or(params.end_time).unwrap_or(now);
    let hours_dur = if params.hours <= 0.0 {
        ChronoDuration::hours(4)
    } else {
        ChronoDuration::milliseconds((params.hours * 3_600_000.0) as i64)
    };
    let start = params
        .start
        .or(params.start_time)
        .unwrap_or_else(|| end - hours_dur);
    if end <= start {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "end must be after start",
            None,
        ));
    }

    let first_ent = first_non_empty(&[&params.entity_id, &params.uuid]);
    let single = if first_ent.is_empty() {
        vec![]
    } else {
        vec![first_ent]
    };
    let requested = normalize_string_list(&[&params.entity_ids, &single]);
    let entity_ids = public_metric_entity_ids(state, meta, &requested)?;
    if entity_ids.is_empty() {
        return Ok(json!({
            "start": start,
            "end": end,
            "stats": [],
            "count": 0,
        }));
    }

    let store = state
        .metrics
        .require_store()
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    let ping_tasks = load_all_ping_tasks(&state.db).unwrap_or_default();
    let task_map = ping_tasks_by_string_id(&ping_tasks);

    let mut task_filter: HashSet<String> = HashSet::new();
    let push_tid = |v: &Value, set: &mut HashSet<String>| {
        if let Some(s) = v.as_str() {
            let t = s.trim();
            if !t.is_empty() {
                set.insert(t.to_string());
            }
        } else if let Some(i) = v.as_i64() {
            set.insert(i.to_string());
        } else if let Some(f) = v.as_f64() {
            set.insert((f as i64).to_string());
        }
    };
    if let Some(ref tid) = params.task_id {
        push_tid(tid, &mut task_filter);
    }
    for tid in &params.task_ids {
        push_tid(tid, &mut task_filter);
    }

    let mp = if params.max_points > 0 {
        params.max_points as usize
    } else if params.downsample_points > 0 {
        params.downsample_points as usize
    } else {
        DEFAULT_METRIC_QUERY_POINTS
    };
    let interval = store
        .compatible_series_interval_for_metric(
            METRIC_PING_LATENCY,
            start,
            now,
            metric_downsample_interval(end - start, mp),
        )
        .await;

    let mut stats = Vec::new();
    for entity_id in &entity_ids {
        let aq = AggregateQuery {
            query: MetricQuery {
                metric_name: METRIC_PING_LATENCY.to_string(),
                entity_id: entity_id.clone(),
                start,
                end,
                tags: BTreeMap::new(),
                order: Order::Asc,
                limit: 0,
                offset: 0,
            },
            aggregation: Aggregation::Avg,
            interval,
            preserve_series: true,
            omit_tags: false,
            bucket_limit: 0,
            bucket_offset: 0,
        };
        let summary = store.ping_series_summary(&aq, now).await.map_err(|e| {
            JsonRpcError::new(INTERNAL_ERROR, format!("Failed to query ping stats: {e}"), None)
        })?;
        let distributions = store
            .ping_task_distributions(entity_id, start, end, now)
            .await
            .map_err(|e| {
                JsonRpcError::new(
                    INTERNAL_ERROR,
                    format!("Failed to query ping distributions: {e}"),
                    None,
                )
            })?;
        stats.extend(build_ping_stats_from_summary(
            entity_id,
            &summary,
            &distributions,
            &task_map,
            &task_filter,
        ));
    }

    stats.sort_by(|a, b| {
        a.entity_id
            .cmp(&b.entity_id)
            .then_with(|| a.task_id.cmp(&b.task_id))
    });
    let count = stats.len();
    Ok(json!({
        "start": start,
        "end": end,
        "interval_seconds": interval.as_secs_f64(),
        "stats": stats,
        "count": count,
    }))
}

#[derive(Serialize)]
struct PingMetricTaskStatsDto {
    entity_id: String,
    task_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    r#type: String,
    #[serde(skip_serializing_if = "is_zero_i32")]
    interval: i32,
    tags: BTreeMap<String, String>,
    total: usize,
    valid: usize,
    loss: f64,
    #[serde(skip_serializing_if = "is_false")]
    loss_approximate: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    min: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    avg: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    latest: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    p50: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    p99: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stddev: Option<f64>,
    p99_p50_ratio: f64,
}

fn group_agg_by_task(points: &[AggregatePoint]) -> HashMap<String, Vec<AggregatePoint>> {
    let mut out: HashMap<String, Vec<AggregatePoint>> = HashMap::new();
    for p in points {
        if let Some(tid) = p.tags.get("task_id").map(|s| s.trim()).filter(|s| !s.is_empty()) {
            out.entry(tid.to_string()).or_default().push(p.clone());
        }
    }
    out
}

fn valid_ping_latency_points(
    points: &[AggregatePoint],
    loss_by_bucket: &HashMap<i64, f64>,
    loss_avail: bool,
) -> Vec<(AggregatePoint, usize)> {
    let mut out = Vec::with_capacity(points.len());
    for p in points {
        if p.count == 0 || p.value < 0.0 || !p.value.is_finite() {
            continue;
        }
        let weight = if loss_avail {
            let ratio = loss_by_bucket
                .get(&p.bucket.timestamp_nanos_opt().unwrap_or(0))
                .copied()
                .unwrap_or(0.0)
                .clamp(0.0, 1.0);
            let valid = ((p.count as f64) * (1.0 - ratio)).round() as usize;
            if valid == 0 {
                continue;
            }
            valid
        } else {
            p.count
        };
        out.push((p.clone(), weight));
    }
    out
}

fn build_ping_stats_from_summary(
    entity_id: &str,
    summary: &SeriesSummary,
    distributions: &HashMap<String, PingDistribution>,
    task_map: &HashMap<String, PingTaskInfo>,
    task_filter: &HashSet<String>,
) -> Vec<PingMetricTaskStatsDto> {
    let avg_g = group_agg_by_task(&summary.avg);
    let min_g = group_agg_by_task(&summary.min);
    let max_g = group_agg_by_task(&summary.max);
    let last_g = group_agg_by_task(&summary.last);
    let loss_g = group_agg_by_task(&summary.loss);
    let loss_avail = loss_g
        .values()
        .any(|pts| pts.iter().any(|p| p.count > 0));

    let mut tids: HashSet<String> = HashSet::new();
    for g in [&avg_g, &min_g, &max_g, &last_g, &loss_g] {
        for k in g.keys() {
            tids.insert(k.clone());
        }
    }

    let mut out = Vec::new();
    for tid in tids {
        if !task_filter.is_empty() && !task_filter.contains(&tid) {
            continue;
        }
        let task_opt = task_map.get(&tid);
        if !task_map.is_empty() {
            let Some(t) = task_opt else { continue };
            if !t.applies_to_client(entity_id) {
                continue;
            }
        }
        let empty = Vec::new();
        let avg_pts = avg_g.get(&tid).unwrap_or(&empty);
        let loss_pts = loss_g.get(&tid).unwrap_or(&empty);
        let mut total: usize = avg_pts.iter().map(|p| p.count).sum();
        if total == 0 {
            total = loss_pts.iter().map(|p| p.count).sum();
        }
        if total == 0 {
            continue;
        }
        let loss_by_bucket: HashMap<i64, f64> = loss_pts
            .iter()
            .filter(|p| p.count > 0)
            .map(|p| (p.bucket.timestamp_nanos_opt().unwrap_or(0), p.value))
            .collect();
        let (loss_rate, valid, approx) = if loss_avail {
            let loss_cnt: f64 = loss_pts
                .iter()
                .filter(|p| p.count > 0)
                .map(|p| p.value.clamp(0.0, 1.0) * p.count as f64)
                .sum();
            let lost = (loss_cnt.round() as usize).min(total);
            (loss_cnt / total as f64 * 100.0, total - lost, false)
        } else {
            let mut lost = 0usize;
            let mut ok = 0usize;
            for p in avg_pts {
                if p.value < 0.0 {
                    lost += p.count;
                } else {
                    ok += p.count;
                }
            }
            (lost as f64 / total as f64 * 100.0, ok, true)
        };

        let (avg, min_v, max_v, latest, p50, p99, stddev) = if valid == 0 {
            (None, None, None, None, None, None, None)
        } else {
            let valid_avg = valid_ping_latency_points(avg_pts, &loss_by_bucket, loss_avail);
            let avg = {
                let mut s = 0.0;
                let mut c = 0usize;
                for (p, w) in &valid_avg {
                    s += p.value * (*w as f64);
                    c += *w;
                }
                if c == 0 {
                    None
                } else {
                    Some(metricstore::round_latency_ms(s / c as f64))
                }
            };
            let min_v = valid_ping_latency_points(
                min_g.get(&tid).unwrap_or(&empty),
                &loss_by_bucket,
                loss_avail,
            )
            .into_iter()
            .map(|(p, _)| p.value)
            .reduce(f64::min)
            .map(metricstore::round_latency_ms);
            let max_v = valid_ping_latency_points(
                max_g.get(&tid).unwrap_or(&empty),
                &loss_by_bucket,
                loss_avail,
            )
            .into_iter()
            .map(|(p, _)| p.value)
            .reduce(f64::max)
            .map(metricstore::round_latency_ms);
            let latest = valid_ping_latency_points(
                last_g.get(&tid).unwrap_or(&empty),
                &loss_by_bucket,
                loss_avail,
            )
            .into_iter()
            .max_by_key(|(p, _)| p.bucket)
            .map(|(p, _)| metricstore::round_latency_ms(p.value));
            let (p50, p99, stddev) = match distributions.get(&tid) {
                Some(d) if d.ok => (
                    Some(metricstore::round_latency_ms(d.p50)),
                    Some(metricstore::round_latency_ms(d.p99)),
                    Some(metricstore::round_latency_ms(d.stddev)),
                ),
                _ => (None, None, None),
            };
            (avg, min_v, max_v, latest, p50, p99, stddev)
        };

        let ratio = match (p50, p99) {
            (Some(a), Some(b)) if a > 0.0 && b >= a => (b - a) / a.clamp(10.0, 50.0),
            _ => 0.0,
        };
        let mut tags = BTreeMap::new();
        tags.insert("task_id".to_string(), tid.clone());
        out.push(PingMetricTaskStatsDto {
            entity_id: entity_id.to_string(),
            task_id: tid,
            name: task_opt.map(|t| t.name.clone()).unwrap_or_default(),
            r#type: task_opt.map(|t| t.task_type.clone()).unwrap_or_default(),
            interval: task_opt.map(|t| t.interval).unwrap_or(0),
            tags,
            total,
            valid,
            loss: loss_rate,
            loss_approximate: approx,
            min: min_v,
            max: max_v,
            avg,
            latest,
            p50,
            p99,
            stddev,
            p99_p50_ratio: ratio,
        });
    }
    out
}

// --- Admin Client Handlers ---

fn handle_admin_add_client(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let name_param = req.get_param_str("name").unwrap_or_default();
    let (uuid, token) = state
        .clients
        .create_client(&name_param)
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    if let Err(e) = state.ping_tasks.add_default_on_client_uuid(&uuid) {
        crate::utils::log::error(
            "clients",
            &format!("Failed to apply default-on ping tasks to new client: {e}"),
        );
    }
    match crate::database::notification::add_load_default_on_client_uuid(&state.db, &uuid) {
        Ok(true) => {
            let _ = state.notifier.reload_load_notification_schedule();
        }
        Ok(false) => {}
        Err(e) => {
            crate::utils::log::error(
                "clients",
                &format!("Failed to apply default-on load notifications to new client: {e}"),
            );
        }
    }
    match crate::database::notification_defaults::apply_defaults_to_new_client(
        &state.db,
        &state.config,
        &uuid,
    ) {
        Ok(true) => {
            let db_c = Arc::clone(&state.db);
            let metrics_c = Arc::clone(&state.metrics);
            let ledger_c = Arc::clone(&state.traffic_ledger);
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = crate::database::notification::ensure_traffic_report_metric_retention(
                        &db_c,
                        &metrics_c,
                        &ledger_c,
                    )
                    .await;
                });
            }
        }
        Ok(false) => {}
        Err(e) => {
            crate::utils::log::error(
                "clients",
                &format!("Failed to apply notification defaults to new client: {e}"),
            );
        }
    }
    if let Err(e) = state.return_route.apply_templates_to_new_client(&uuid) {
        crate::utils::log::error(
            "clients",
            &format!("Failed to apply return-route templates to new client: {e}"),
        );
    }
    if let Err(e) = state.billing.ensure_initial_price_versions(Utc::now()) {
        crate::utils::log::error(
            "clients",
            &format!("Failed to create initial billing price version: {e}"),
        );
    }
    let display = if name_param.trim().is_empty() {
        uuid.clone()
    } else {
        name_param.trim().to_string()
    };
    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "info",
        "audit.client_create",
        &[("name", &display)],
    );
    Ok(json!({ "uuid": uuid, "token": token }))
}

fn handle_admin_edit_client(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let update: Map<String, Value> =
        serde_json::from_value(req.params.clone().unwrap_or(Value::Null))
            .map_err(|_| JsonRpcError::new(INVALID_PARAMS, "Invalid params", None))?;
    let uuid = update
        .get("uuid")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if uuid.is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "Invalid or missing UUID",
            None,
        ));
    }
    let reset_changed = update.contains_key("traffic_reset_day")
        || update.contains_key("traffic_reset_time")
        || update.contains_key("traffic_reset_timezone");

    let (dispatch, _) = state
        .clients
        .save_client_for_dispatch(update)
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;

    if reset_changed {
        let blocked = state.metrics.entity_writes_blocked(&uuid);
        if dispatch.runtime_changed {
            let (_, sent, _) = state
                .agent_hub
                .dispatch_v2_config(&uuid, &dispatch.config, blocked);
            if sent {
                state
                    .clients
                    .mark_deployment_config_sent(&uuid, dispatch.delivery.revision)
                    .map_err(|e| {
                        JsonRpcError::new(
                            INTERNAL_ERROR,
                            format!("Failed to update deployment delivery state: {e}"),
                            None,
                        )
                    })?;
            }
        } else if !dispatch.has_profile {
            if let Ok(Some(client_info)) = state.clients.get_client_by_uuid(&uuid) {
                if client_info.traffic_reset_day.is_some() {
                    let cfg = clients::agent_month_rotate_config(&client_info);
                    state.agent_hub.dispatch_v2_event(
                        &uuid,
                        v2::METHOD_AGENT_CONFIG,
                        serde_json::to_value(&cfg).unwrap_or(Value::Null),
                        blocked,
                    );
                }
            }
        }
    }

    let display = state.clients.display_name(&uuid);
    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "info",
        "audit.client_edit",
        &[("name", &display)],
    );
    Ok(Value::Null)
}

fn handle_admin_remove_client(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let uuid = req.get_param_str("uuid").unwrap_or_default();
    if uuid.is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "Invalid or missing UUID",
            None,
        ));
    }
    let client_name = state.clients.display_name(&uuid);
    state.metrics.block_entity_writes(&uuid);
    state.firewall.clear_node(&uuid);
    state.remote_sessions.close_client_sessions(&uuid);
    state.agent_hub.delete_connected_client(&uuid);
    state.notifier.forget_client(&uuid);
    let ping_tasks_changed = match state.clients.delete_client_db(&uuid) {
        Ok(changed) => changed,
        Err(e) => {
            state.metrics.unblock_entity_writes(&uuid);
            return Err(JsonRpcError::new(
                INTERNAL_ERROR,
                format!("Failed to delete client: {e}"),
                None,
            ));
        }
    };
    state.agent_hub.delete_connected_client(&uuid);
    state.remote_sessions.close_client_sessions(&uuid);
    if ping_tasks_changed {
        let _ = state.ping_tasks.reload_schedule();
    }
    let _ = state.return_route.reload_schedule();
    if let Err(e) = state.notifier.reload_load_notification_schedule() {
        return Err(JsonRpcError::new(
            INTERNAL_ERROR,
            format!("Client deleted but failed to reload load notification schedule: {e}"),
            None,
        ));
    }
    state.notifier.forget_client(&uuid);

    let metrics = Arc::clone(&state.metrics);
    tokio::spawn(async move {
        let _ = metrics.process_pending_cleanup_jobs().await;
    });

    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "warn",
        "audit.client_delete",
        &[("name", &client_name)],
    );
    Ok(Value::Null)
}

fn handle_admin_get_client(
    state: &AppState,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let uuid = req.get_param_str_or_pos("uuid", 0).unwrap_or_default();
    if uuid.is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "Invalid or missing UUID",
            None,
        ));
    }
    let mut client = state
        .clients
        .get_client_by_uuid(&uuid)
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?
        .ok_or_else(|| JsonRpcError::new(INTERNAL_ERROR, "record not found", None))?;
    client.token.clear();
    Ok(serde_json::to_value(client).unwrap_or(Value::Null))
}

fn handle_admin_list_clients(
    state: &AppState,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let view = req.get_param_str("view").unwrap_or_default();
    let summary = view.trim().eq_ignore_ascii_case("summary");
    let mut list = state
        .clients
        .get_all_client_basic_info()
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    for c in &mut list {
        c.token.clear();
        if summary {
            c.public_remark.clear();
            c.cpu_name.clear();
            c.gpu_name.clear();
            c.kernel_version.clear();
            c.virtualization.clear();
        }
    }
    Ok(serde_json::to_value(list).unwrap_or_else(|_| json!([])))
}

fn handle_admin_get_client_token(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let uuid = req.get_param_str("uuid").unwrap_or_default();
    if uuid.is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "Invalid or missing UUID",
            None,
        ));
    }
    let token = state
        .clients
        .get_client_token_by_uuid(&uuid)
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?
        .ok_or_else(|| JsonRpcError::new(INTERNAL_ERROR, "record not found", None))?;
    let name = state.clients.display_name(&uuid);
    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "info",
        "audit.client_token_view",
        &[("name", &name)],
    );
    Ok(json!({ "token": token }))
}

fn handle_admin_rotate_client_token(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let uuid = req.get_param_str("uuid").unwrap_or_default();
    if uuid.is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "Invalid or missing UUID",
            None,
        ));
    }
    let (token, expires_at) = state
        .clients
        .rotate_client_token(&uuid, Duration::from_secs(24 * 3600))
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    let name = state.clients.display_name(&uuid);
    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "warn",
        "audit.client_token_rotate",
        &[("name", &name)],
    );
    Ok(json!({
        "token": token,
        "previous_token_expires_at": expires_at,
    }))
}

fn handle_admin_order_clients(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let order: HashMap<String, i32> =
        serde_json::from_value(req.params.clone().unwrap_or(Value::Null)).map_err(|e| {
            JsonRpcError::new(
                INVALID_PARAMS,
                format!("Invalid or missing request body: {e}"),
                None,
            )
        })?;
    state.clients.update_client_order(&order).map_err(|e| {
        JsonRpcError::new(
            INTERNAL_ERROR,
            format!("Failed to update client weight: {e}"),
            None,
        )
    })?;
    auditlog::event(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "info",
        "audit.order_clients",
        None,
    );
    Ok(Value::Null)
}

fn handle_admin_get_deployment_profile(
    state: &AppState,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let uuid = req.get_param_str("uuid").unwrap_or_default();
    if uuid.is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "Invalid or missing UUID",
            None,
        ));
    }
    let (profile, saved, delivery_state) = state
        .clients
        .get_deployment_profile_with_delivery(&uuid)
        .map_err(|e| {
            if e.contains("not found") || e.contains("QueryReturnedNoRows") {
                JsonRpcError::new(INVALID_PARAMS, "Client not found", None)
            } else {
                JsonRpcError::new(
                    INTERNAL_ERROR,
                    format!("Failed to load deployment profile: {e}"),
                    None,
                )
            }
        })?;
    Ok(json!({
        "profile": profile,
        "saved": saved,
        "delivery_state": delivery_state,
    }))
}

fn handle_admin_save_deployment_profile(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    #[derive(Deserialize)]
    struct Params {
        uuid: String,
        profile: DeploymentProfile,
    }
    let params: Params =
        serde_json::from_value(req.params.clone().unwrap_or(Value::Null))
            .map_err(|_| JsonRpcError::new(INVALID_PARAMS, "Invalid deployment profile", None))?;
    if params.uuid.is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "Invalid deployment profile",
            None,
        ));
    }
    let (profile, mut delivery_state, runtime_changed) = state
        .clients
        .save_deployment_profile_for_dispatch(&params.uuid, params.profile)
        .map_err(|e| {
            if e.contains("not found") || e.contains("QueryReturnedNoRows") {
                JsonRpcError::new(INVALID_PARAMS, "Client not found", None)
            } else {
                JsonRpcError::new(INVALID_PARAMS, e, None)
            }
        })?;

    let mut delivery = "saved".to_string();
    if runtime_changed {
        let mut runtime_cfg = profile.runtime_config();
        runtime_cfg.revision = delivery_state.revision;
        if let Ok(Some(client_info)) = state.clients.get_client_by_uuid(&params.uuid) {
            clients::apply_reset_clock(&mut runtime_cfg, &client_info);
        }
        let blocked = state.metrics.entity_writes_blocked(&params.uuid);
        let (_, sent, supported) = state
            .agent_hub
            .dispatch_v2_config(&params.uuid, &runtime_cfg, blocked);
        if sent {
            delivery = "sent".to_string();
            state
                .clients
                .mark_deployment_config_sent(&params.uuid, delivery_state.revision)
                .map_err(|e| {
                    JsonRpcError::new(
                        INTERNAL_ERROR,
                        format!("Failed to update deployment delivery state: {e}"),
                        None,
                    )
                })?;
            delivery_state.status = DEPLOYMENT_DELIVERY_SENT.to_string();
        } else if !supported && state.agent_hub.is_present(&params.uuid) {
            delivery = "agent_upgrade_required".to_string();
        }
    } else {
        delivery = delivery_state.status.clone();
    }

    let name = state.clients.display_name(&params.uuid);
    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "info",
        "audit.deployment_save",
        &[("name", &name)],
    );
    Ok(json!({
        "profile": profile,
        "delivery": delivery,
        "delivery_state": delivery_state,
        "runtime_changed": runtime_changed,
    }))
}

// --- Admin Dashboard Handlers ---

#[derive(Debug, Clone, Serialize)]
pub struct DashboardTrafficRankItem {
    pub uuid: String,
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ipv4: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ipv6: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub group: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tags: String,
    pub up: i64,
    pub down: i64,
    pub billable: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub detail_url: String,
}

#[derive(Debug, Clone, Serialize)]
struct DashboardTrafficDay {
    day: String,
    up: i64,
    down: i64,
    billable: i64,
}

#[derive(Debug, Clone, Serialize)]
struct DashboardTrafficHour {
    hour: String,
    up: i64,
    down: i64,
}

#[derive(Debug, Clone, Serialize)]
struct DashboardTrafficSummary {
    today_up: i64,
    today_down: i64,
    today_billable: i64,
    period_up: i64,
    period_down: i64,
    period_billable: i64,
    period_days: usize,
    daily_average_up: i64,
    daily_average_down: i64,
    daily_average_billable: i64,
    hourly: Vec<DashboardTrafficHour>,
    daily: Vec<DashboardTrafficDay>,
    ranking: Vec<DashboardTrafficRankItem>,
    history_ready: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    error: String,
}

fn parse_ranking_limit(req: &JsonRpcRequest) -> usize {
    if let Some(raw) = req.get_param_str("limit") {
        if let Ok(n) = raw.trim().parse::<usize>() {
            if matches!(n, 0 | 5 | 10 | 15 | 20) {
                return n;
            }
        }
    }
    5
}

fn dashboard_percent(v: f64) -> f64 {
    if !v.is_finite() || v <= 0.0 {
        0.0
    } else {
        v.min(100.0)
    }
}

fn dashboard_usage_percent(used: i64, total: i64) -> f64 {
    if used <= 0 || total <= 0 {
        return 0.0;
    }
    dashboard_percent(used as f64 / total as f64 * 100.0)
}

fn server_detail_url(state: &AppState, uuid: &str) -> String {
    public_ui::active_theme_navigation(&state.db.data_dir, &state.config).server_detail_url(uuid, 0)
}

fn parse_dashboard_summary_sections(req: &JsonRpcRequest) -> HashSet<String> {
    let raw = req.get_param_str("sections").unwrap_or_default();
    if raw.trim().is_empty() {
        return ["servers", "resources", "storage", "return_route", "alerts"]
            .into_iter()
            .map(String::from)
            .collect();
    }
    raw.split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

fn parse_dashboard_chart_sections(req: &JsonRpcRequest) -> HashSet<String> {
    let raw = req.get_param_str("sections").unwrap_or_default();
    if raw.trim().is_empty() {
        return ["traffic", "latency", "latency_jitter", "packet_loss"]
            .into_iter()
            .map(String::from)
            .collect();
    }
    raw.split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

async fn handle_admin_get_dashboard(
    state: &AppState,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let now = Utc::now();
    let limit = parse_ranking_limit(req);
    let sections = parse_dashboard_summary_sections(req);
    let need_servers = sections.contains("servers");
    let need_resources = sections.contains("resources");
    let need_storage = sections.contains("storage");
    let need_return_route = sections.contains("return_route");
    let need_alerts = sections.contains("alerts");

    let client_list = if need_servers || need_resources || need_alerts {
        state
            .clients
            .get_all_client_basic_info()
            .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?
    } else {
        Vec::new()
    };

    // Servers
    let online_set: HashSet<String> = if need_servers {
        state.agent_hub.get_all_online_uuids().into_iter().collect()
    } else {
        HashSet::new()
    };
    let latest = if need_servers || need_resources {
        state.agent_hub.get_latest_reports()
    } else {
        HashMap::new()
    };
    let mut online_count = 0usize;
    let mut offline_nodes = Vec::new();
    if need_servers {
        for c in &client_list {
            if online_set.contains(&c.uuid) {
                online_count += 1;
                continue;
            }
            let last_seen = latest.get(&c.uuid).map(|r| r.updated_at);
            offline_nodes.push(json!({
                "uuid": c.uuid,
                "name": c.name,
                "region": c.region,
                "last_seen": last_seen,
            }));
        }
    }

    // Resources
    #[derive(Clone, Serialize)]
    struct ResItem {
        uuid: String,
        name: String,
        cpu: f64,
        memory: f64,
        disk: f64,
        #[serde(skip_serializing_if = "String::is_empty")]
        detail_url: String,
    }
    let mut res_items: Vec<ResItem> = Vec::new();
    if need_resources {
        for c in &client_list {
            let Some(rep) = latest.get(&c.uuid) else {
                continue;
            };
            let name = if c.name.trim().is_empty() {
                c.uuid.clone()
            } else {
                c.name.trim().to_string()
            };
            res_items.push(ResItem {
                uuid: c.uuid.clone(),
                name,
                cpu: dashboard_percent(rep.cpu.usage),
                memory: dashboard_usage_percent(rep.ram.used, rep.ram.total),
                disk: dashboard_usage_percent(rep.disk.used, rep.disk.total),
                detail_url: server_detail_url(state, &c.uuid),
            });
        }
    }
    let top_res = |key_fn: fn(&ResItem) -> f64| -> Vec<ResItem> {
        let mut sorted = res_items.clone();
        sorted.sort_by(|a, b| {
            key_fn(b)
                .total_cmp(&key_fn(a))
                .then_with(|| a.name.cmp(&b.name))
        });
        if limit > 0 && sorted.len() > limit {
            sorted.truncate(limit);
        }
        sorted
    };

    // Database & Storage
    let (db_status, database_files, wal, shm, retention_days, last_compacted_at) = if need_storage {
        let db_status: DatabaseStatusResponse = build_database_status(state).await;
        let mut database_files = 0i64;
        let mut wal = 0i64;
        let mut shm = 0i64;
        let mut last_compacted_at: Option<DateTime<Utc>> = None;
        for s in [&db_status.main, &db_status.monitoring] {
            if s.location == "local" {
                if let Some(ref f) = s.files {
                    database_files += f.database;
                    wal += f.wal;
                    shm += f.shm;
                }
                if let Some(ref rt) = s.runtime {
                    if let Some(comp) = rt.last_cycle_completed_at {
                        if last_compacted_at.map(|cur| comp > cur).unwrap_or(true) {
                            last_compacted_at = Some(comp);
                        }
                    }
                }
            }
        }
        let retention_days = state
            .metrics
            .get_retention_summary()
            .await
            .map(|r| r.max_days)
            .unwrap_or(0);
        (
            Some(db_status),
            database_files,
            wal,
            shm,
            retention_days,
            last_compacted_at,
        )
    } else {
        (None, 0, 0, 0, 0, None)
    };

    let return_route_val = if need_return_route {
        serde_json::to_value(crate::web::rpc_s3::build_dashboard_return_route(state))
            .unwrap_or_else(|_| json!({}))
    } else {
        serde_json::to_value(crate::database::return_route::ReturnRouteSummary::default())
            .unwrap_or_else(|_| json!({}))
    };
    let alerts_val = if need_alerts {
        serde_json::to_value(crate::web::rpc_s3::build_dashboard_alerts(state, &client_list, now).await)
            .unwrap_or_else(|_| json!({}))
    } else {
        serde_json::to_value(crate::web::rpc_s3::DashboardAlertSummaries::default())
            .unwrap_or_else(|_| json!({}))
    };

    Ok(json!({
        "servers": {
            "total": if need_servers { client_list.len() } else { 0 },
            "online": online_count,
            "offline": offline_nodes.len(),
            "offline_nodes": offline_nodes,
        },
        "resources": {
            "cpu": top_res(|i| i.cpu),
            "memory": top_res(|i| i.memory),
            "disk": top_res(|i| i.disk),
        },
        "database": db_status,
        "storage": {
            "database_files": database_files,
            "wal": wal,
            "shm": shm,
            "retention_days": retention_days,
            "last_compacted_at": last_compacted_at,
        },
        "return_route": return_route_val,
        "alerts": alerts_val,
        "generated_at": now,
    }))
}

async fn load_dashboard_traffic_summary(
    state: &AppState,
    client_list: &[Client],
    now: DateTime<Utc>,
    ranking_limit: usize,
    store_today_cache: bool,
) -> Result<DashboardTrafficSummary, String> {
    let tz = load_dashboard_timezone(state);
    let today = timeutil::day_start_utc_in(tz, now);
    let start = timeutil::add_days_in(tz, today, -(DASHBOARD_HISTORY_DAYS - 1));
    let start_key = timeutil::format_date_in(tz, start);
    let today_key = timeutil::format_date_in(tz, today);

    let rows: Vec<(String, String, i64, i64)> = state.db.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT client, day, up_bytes, down_bytes FROM traffic_daily_ledgers
             WHERE day >= ?1 AND day < ?2",
        )?;
        let mapped = stmt.query_map(params![start_key, today_key], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in mapped {
            out.push(r?);
        }
        Ok(out)
    })?;

    let adjustments = state
        .traffic_ledger
        .daily_adjustments(start, timeutil::add_days_in(tz, today, 1))?;

    let client_ids: Vec<String> = client_list.iter().map(|c| c.uuid.clone()).collect();
    let (today_usage, today_hourly) = state
        .traffic_ledger
        .metric_usage_by_hour_batch(&state.metrics, &client_ids, today, now)
        .await?;

    let clients_by_id: HashMap<&str, &Client> = client_list
        .iter()
        .map(|c| (c.uuid.as_str(), c))
        .collect();

    let local_now = now.with_timezone(&tz);
    let mut hourly: Vec<DashboardTrafficHour> = (0..=(local_now.hour() as usize))
        .map(|h| DashboardTrafficHour {
            hour: format!("{h:02}:00"),
            up: 0,
            down: 0,
        })
        .collect();

    let mut daily: Vec<DashboardTrafficDay> = Vec::with_capacity(DASHBOARD_HISTORY_DAYS as usize);
    let mut day_idx: HashMap<String, usize> = HashMap::new();
    for offset in 0..DASHBOARD_HISTORY_DAYS {
        let k = timeutil::format_date_in(tz, timeutil::add_days_in(tz, start, offset));
        day_idx.insert(k.clone(), daily.len());
        daily.push(DashboardTrafficDay {
            day: k,
            up: 0,
            down: 0,
            billable: 0,
        });
    }

    let mut seen: HashSet<String> = HashSet::with_capacity(rows.len());
    for (cid, day, up_b, down_b) in rows {
        let Some(&client) = clients_by_id.get(cid.as_str()) else {
            continue;
        };
        let Some(&idx) = day_idx.get(&day) else {
            continue;
        };
        let adj_key = format!("{cid}\x00{day}");
        let adj = adjustments.get(&adj_key).copied().unwrap_or_default();
        let usage = apply_adjustment(Usage { up: up_b, down: down_b }, adj);
        daily[idx].up += usage.up;
        daily[idx].down += usage.down;
        if client.price > 0.0 {
            daily[idx].billable += billable_usage(&client.traffic_limit_type, usage.up, usage.down);
        }
        seen.insert(adj_key);
    }

    let mut today_up = 0i64;
    let mut today_down = 0i64;
    let mut today_billable = 0i64;
    let mut today_items = Vec::with_capacity(client_list.len());
    let mut ranking = Vec::new();
    let today_idx = day_idx.get(&today_key).copied();

    for client in client_list {
        let adj_key = format!("{}\x00{}", client.uuid, today_key);
        let adj = adjustments.get(&adj_key).copied().unwrap_or_default();
        let raw = today_usage.get(&client.uuid).copied().unwrap_or_default();
        let usage = apply_adjustment(raw, adj);
        if let Some(idx) = today_idx {
            daily[idx].up += usage.up;
            daily[idx].down += usage.down;
        }
        let billable = if client.price > 0.0 {
            billable_usage(&client.traffic_limit_type, usage.up, usage.down)
        } else {
            0
        };
        if let Some(idx) = today_idx {
            daily[idx].billable += billable;
        }
        today_up += usage.up;
        today_down += usage.down;
        today_billable += billable;

        let rank_billable = billable_usage(&client.traffic_limit_type, usage.up, usage.down);
        let mut item = rank_item_for_client(client, usage.up, usage.down, rank_billable);
        item.detail_url = server_detail_url(state, &client.uuid);
        today_items.push(item.clone());
        if rank_billable > 0 {
            ranking.push(item);
        }

        if let Some(h_list) = today_hourly.get(&client.uuid) {
            for h in apply_hourly_adjustment(h_list, adj, now) {
                let hr = h.hour.with_timezone(&tz).hour() as usize;
                if hr < hourly.len() {
                    hourly[hr].up += h.usage.up;
                    hourly[hr].down += h.usage.down;
                }
            }
        }
    }

    for h in 1..hourly.len() {
        hourly[h].up += hourly[h - 1].up;
        hourly[h].down += hourly[h - 1].down;
    }

    ranking.sort_by(|a, b| b.billable.cmp(&a.billable).then_with(|| a.name.cmp(&b.name)));
    if ranking_limit > 0 && ranking.len() > ranking_limit {
        ranking.truncate(ranking_limit);
    }

    let mut period_up = 0i64;
    let mut period_down = 0i64;
    let mut period_billable = 0i64;
    for d in &daily {
        period_up += d.up;
        period_down += d.down;
        period_billable += d.billable;
    }
    let period_days = daily.len();
    let (daily_average_up, daily_average_down, daily_average_billable) = if period_days > 0 {
        let days = period_days as i64;
        (
            period_up / days,
            period_down / days,
            period_billable / days,
        )
    } else {
        (0, 0, 0)
    };

    let expected_rows = client_list.len() * (DASHBOARD_HISTORY_DAYS as usize - 1);
    let history_ready = seen.len() == expected_rows;

    if store_today_cache {
        let mut g = state.dashboard_today_cache.lock().unwrap();
        *g = Some((today_key, now, today_items));
    }

    Ok(DashboardTrafficSummary {
        today_up,
        today_down,
        today_billable,
        period_up,
        period_down,
        period_billable,
        period_days,
        daily_average_up,
        daily_average_down,
        daily_average_billable,
        hourly,
        daily,
        ranking,
        history_ready,
        error: String::new(),
    })
}

fn rank_item_for_client(
    client: &Client,
    up: i64,
    down: i64,
    billable: i64,
) -> DashboardTrafficRankItem {
    let name = if client.name.trim().is_empty() {
        client.uuid.clone()
    } else {
        client.name.trim().to_string()
    };
    DashboardTrafficRankItem {
        uuid: client.uuid.clone(),
        name,
        ipv4: client.ipv4.clone(),
        ipv6: client.ipv6.clone(),
        group: client.group.clone(),
        tags: client.tags.clone(),
        up,
        down,
        billable,
        detail_url: String::new(),
    }
}

#[derive(Debug, Clone, Serialize)]
struct DashboardLatencyPoint {
    time: DateTime<Utc>,
    average: f64,
}

#[derive(Debug, Clone, Serialize)]
struct DashboardLatencyRankItem {
    uuid: String,
    name: String,
    average: f64,
    #[serde(skip_serializing_if = "is_zero_u64")]
    task_id: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    task_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    detail_url: String,
    #[serde(skip)]
    client_order: usize,
}

#[derive(Debug, Clone, Serialize)]
struct DashboardLatencyJitterRankItem {
    uuid: String,
    name: String,
    previous: f64,
    current: f64,
    delta: f64,
    #[serde(skip_serializing_if = "is_zero_u64")]
    task_id: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    task_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    detail_url: String,
    #[serde(skip)]
    client_order: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
struct DashboardLatencySummary {
    average: f64,
    targets: usize,
    points: Vec<DashboardLatencyPoint>,
    ranking: Vec<DashboardLatencyRankItem>,
    jitter_ranking: Vec<DashboardLatencyJitterRankItem>,
    #[serde(skip_serializing_if = "String::is_empty")]
    jitter_error: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    error: String,
}

#[derive(Debug, Clone, Serialize)]
struct DashboardPacketLossRankItem {
    uuid: String,
    name: String,
    task_id: u64,
    task_name: String,
    loss_rate: f64,
    lost: i64,
    total: i64,
    valid: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    detail_url: String,
    #[serde(skip)]
    client_order: usize,
}

#[derive(Debug, Clone, Serialize)]
struct DashboardPacketLossSummary {
    window_minutes: i64,
    ranking: Vec<DashboardPacketLossRankItem>,
    #[serde(skip_serializing_if = "String::is_empty")]
    error: String,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn dashboard_node_name(client: &Client) -> String {
    let trimmed = client.name.trim();
    if trimmed.is_empty() {
        client.uuid.clone()
    } else {
        trimmed.to_string()
    }
}

fn dashboard_ping_task_name(task: &PingTaskInfo) -> String {
    let trimmed = task.name.trim();
    if trimmed.is_empty() {
        format!("#{}", task.id)
    } else {
        trimmed.to_string()
    }
}

fn server_detail_url_with_task(state: &AppState, uuid: &str, task_id: u64) -> String {
    public_ui::active_theme_navigation(&state.db.data_dir, &state.config)
        .server_detail_url(uuid, task_id)
}

async fn load_dashboard_latency(
    state: &AppState,
    client_list: &[Client],
    ping_tasks: &[PingTaskInfo],
    now: DateTime<Utc>,
    ranking_limit: usize,
) -> Result<DashboardLatencySummary, String> {
    let mut result = DashboardLatencySummary {
        targets: ping_tasks.len(),
        ..Default::default()
    };
    let store = state.metrics.require_store()?;
    let start = now - ChronoDuration::hours(6);
    let interval = store
        .compatible_series_interval_for_metric(
            METRIC_PING_LATENCY,
            start,
            now,
            Duration::from_secs(3600),
        )
        .await;
    let series = store
        .series(
            &AggregateQuery {
                query: MetricQuery {
                    metric_name: METRIC_PING_LATENCY.to_string(),
                    entity_id: String::new(),
                    start,
                    end: now,
                    tags: BTreeMap::new(),
                    order: Order::Asc,
                    limit: 0,
                    offset: 0,
                },
                aggregation: Aggregation::Avg,
                interval,
                preserve_series: true,
                omit_tags: false,
                bucket_limit: 0,
                bucket_offset: 0,
            },
            now,
        )
        .await
        .map_err(|e| format!("query six-hour latency window: {e}"))?;

    let clients_by_id: HashSet<&str> = client_list.iter().map(|c| c.uuid.as_str()).collect();
    let tasks_by_id: HashSet<u64> = ping_tasks.iter().map(|t| t.id).collect();
    let mut buckets: BTreeMap<DateTime<Utc>, (f64, usize)> = BTreeMap::new();
    let mut per_series: HashMap<(String, u64), (f64, usize)> = HashMap::new();

    for point in &series {
        if point.count == 0 || point.value < 0.0 || !point.value.is_finite() {
            continue;
        }
        if !clients_by_id.contains(point.entity_id.as_str()) {
            continue;
        }
        let weighted = point.value * point.count as f64;
        let b = buckets.entry(point.bucket.with_timezone(&Utc)).or_insert((0.0, 0));
        b.0 += weighted;
        b.1 += point.count;

        if let Some(tid) = point
            .tags
            .get("task_id")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&id| id > 0 && tasks_by_id.contains(&id))
        {
            let e = per_series
                .entry((point.entity_id.clone(), tid))
                .or_insert((0.0, 0));
            e.0 += weighted;
            e.1 += point.count;
        }
    }

    let mut total_sum = 0.0;
    let mut total_count = 0usize;
    for (ts, (sum, cnt)) in buckets {
        if cnt == 0 {
            continue;
        }
        result.points.push(DashboardLatencyPoint {
            time: ts,
            average: metricstore::round_latency_ms(sum / cnt as f64),
        });
        total_sum += sum;
        total_count += cnt;
    }
    if total_count > 0 {
        result.average = metricstore::round_latency_ms(total_sum / total_count as f64);
    }

    let mut ranking: Vec<DashboardLatencyRankItem> = Vec::new();
    for (order, client) in client_list.iter().enumerate() {
        for task in ping_tasks {
            if !task.applies_to_client(&client.uuid) {
                continue;
            }
            if let Some(&(sum, cnt)) = per_series.get(&(client.uuid.clone(), task.id)) {
                if cnt == 0 {
                    continue;
                }
                ranking.push(DashboardLatencyRankItem {
                    uuid: client.uuid.clone(),
                    name: dashboard_node_name(client),
                    average: metricstore::round_latency_ms(sum / cnt as f64),
                    task_id: task.id,
                    task_name: dashboard_ping_task_name(task),
                    detail_url: server_detail_url_with_task(state, &client.uuid, task.id),
                    client_order: order,
                });
            }
        }
    }
    ranking.sort_by(|a, b| {
        b.average
            .total_cmp(&a.average)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.task_name.cmp(&b.task_name))
            .then_with(|| a.client_order.cmp(&b.client_order))
    });
    ranking.truncate(ranking_limit);
    result.ranking = ranking;
    Ok(result)
}

async fn load_dashboard_latency_jitter(
    state: &AppState,
    client_list: &[Client],
    ping_tasks: &[PingTaskInfo],
    now: DateTime<Utc>,
    ranking_limit: usize,
) -> Result<Vec<DashboardLatencyJitterRankItem>, String> {
    let store = state.metrics.require_store()?;
    if ping_tasks.is_empty() || client_list.is_empty() {
        return Ok(Vec::new());
    }
    let cur_min_ts = (now.timestamp() / 60) * 60;
    let current_minute = DateTime::from_timestamp(cur_min_ts, 0).unwrap_or(now);
    let start = current_minute - ChronoDuration::minutes(10);
    let series = store
        .series(
            &AggregateQuery {
                query: MetricQuery {
                    metric_name: METRIC_PING_LATENCY.to_string(),
                    entity_id: String::new(),
                    start,
                    end: now,
                    tags: BTreeMap::new(),
                    order: Order::Asc,
                    limit: 0,
                    offset: 0,
                },
                aggregation: Aggregation::Avg,
                interval: Duration::from_secs(60),
                preserve_series: true,
                omit_tags: false,
                bucket_limit: 0,
                bucket_offset: 0,
            },
            now,
        )
        .await
        .map_err(|e| format!("query latency jitter window: {e}"))?;

    let tasks_by_id: HashSet<u64> = ping_tasks.iter().map(|t| t.id).collect();
    let mut by_series: HashMap<(String, u64), HashMap<i64, (f64, usize)>> = HashMap::new();
    for p in &series {
        if p.count == 0 || p.value < 0.0 || !p.value.is_finite() {
            continue;
        }
        let Some(tid) = p
            .tags
            .get("task_id")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&id| id > 0 && tasks_by_id.contains(&id))
        else {
            continue;
        };
        let min_ts = (p.bucket.timestamp() / 60) * 60;
        let entry = by_series
            .entry((p.entity_id.clone(), tid))
            .or_default()
            .entry(min_ts)
            .or_insert((0.0, 0));
        entry.0 += p.value * p.count as f64;
        entry.1 += p.count;
    }

    let mut ranking = Vec::new();
    for (order, client) in client_list.iter().enumerate() {
        for task in ping_tasks {
            if !task.applies_to_client(&client.uuid) {
                continue;
            }
            let Some(buckets) = by_series.get(&(client.uuid.clone(), task.id)) else {
                continue;
            };
            let mut found = None;
            let mut later = cur_min_ts;
            let min_limit = cur_min_ts - 600;
            while later >= min_limit {
                let earlier = later - 60;
                if let (Some(&(ps, pc)), Some(&(cs, cc))) = (buckets.get(&earlier), buckets.get(&later))
                {
                    if pc > 0 && cc > 0 {
                        found = Some((
                            metricstore::round_latency_ms(ps / pc as f64),
                            metricstore::round_latency_ms(cs / cc as f64),
                        ));
                        break;
                    }
                }
                later -= 60;
            }
            if let Some((previous, current)) = found {
                ranking.push(DashboardLatencyJitterRankItem {
                    uuid: client.uuid.clone(),
                    name: dashboard_node_name(client),
                    previous,
                    current,
                    delta: metricstore::round_latency_ms(current - previous),
                    task_id: task.id,
                    task_name: dashboard_ping_task_name(task),
                    detail_url: server_detail_url_with_task(state, &client.uuid, task.id),
                    client_order: order,
                });
            }
        }
    }
    ranking.sort_by(|a, b| {
        b.delta
            .total_cmp(&a.delta)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.task_name.cmp(&b.task_name))
            .then_with(|| a.client_order.cmp(&b.client_order))
    });
    ranking.truncate(ranking_limit);
    Ok(ranking)
}

async fn load_dashboard_packet_loss(
    state: &AppState,
    client_list: &[Client],
    ping_tasks: &[PingTaskInfo],
    now: DateTime<Utc>,
    ranking_limit: usize,
) -> Result<DashboardPacketLossSummary, String> {
    let mut result = DashboardPacketLossSummary {
        window_minutes: 15,
        ranking: Vec::new(),
        error: String::new(),
    };
    let store = state.metrics.require_store()?;
    if ping_tasks.is_empty() || client_list.is_empty() {
        return Ok(result);
    }
    let window = Duration::from_secs(15 * 60);
    let start = now - ChronoDuration::minutes(15);
    let series = store
        .series(
            &AggregateQuery {
                query: MetricQuery {
                    metric_name: METRIC_PING_LOSS.to_string(),
                    entity_id: String::new(),
                    start,
                    end: now,
                    tags: BTreeMap::new(),
                    order: Order::Asc,
                    limit: 0,
                    offset: 0,
                },
                aggregation: Aggregation::Avg,
                interval: window,
                preserve_series: true,
                omit_tags: false,
                bucket_limit: 0,
                bucket_offset: 0,
            },
            now,
        )
        .await
        .map_err(|e| format!("query fifteen-minute packet-loss window: {e}"))?;

    let clients_by_id: HashSet<&str> = client_list.iter().map(|c| c.uuid.as_str()).collect();
    let tasks_by_id: HashSet<u64> = ping_tasks.iter().map(|t| t.id).collect();
    let mut aggs: HashMap<(String, u64), (f64, i64)> = HashMap::new();
    for p in &series {
        if p.count == 0 || !p.value.is_finite() {
            continue;
        }
        if !clients_by_id.contains(p.entity_id.as_str()) {
            continue;
        }
        let Some(tid) = p
            .tags
            .get("task_id")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&id| id > 0 && tasks_by_id.contains(&id))
        else {
            continue;
        };
        let clamped = p.value.clamp(0.0, 1.0);
        let e = aggs.entry((p.entity_id.clone(), tid)).or_insert((0.0, 0));
        e.0 += clamped * p.count as f64;
        e.1 += p.count as i64;
    }

    let mut ranking = Vec::new();
    for (order, client) in client_list.iter().enumerate() {
        if !state.agent_hub.is_present(&client.uuid) {
            continue;
        }
        for task in ping_tasks {
            if !task.applies_to_client(&client.uuid) {
                continue;
            }
            let Some(&(losses, total)) = aggs.get(&(client.uuid.clone(), task.id)) else {
                continue;
            };
            if total <= 0 {
                continue;
            }
            let lost = losses.round() as i64;
            if lost <= 0 {
                continue;
            }
            let loss_rate = losses / total as f64 * 100.0;
            ranking.push(DashboardPacketLossRankItem {
                uuid: client.uuid.clone(),
                name: dashboard_node_name(client),
                task_id: task.id,
                task_name: dashboard_ping_task_name(task),
                loss_rate,
                lost,
                total,
                valid: (total - lost).max(0),
                detail_url: server_detail_url_with_task(state, &client.uuid, task.id),
                client_order: order,
            });
        }
    }
    ranking.sort_by(|a, b| {
        b.loss_rate
            .total_cmp(&a.loss_rate)
            .then_with(|| b.lost.cmp(&a.lost))
            .then_with(|| b.valid.cmp(&a.valid))
            .then_with(|| a.client_order.cmp(&b.client_order))
    });
    ranking.truncate(ranking_limit);
    result.ranking = ranking;
    Ok(result)
}

async fn handle_admin_get_dashboard_charts(
    state: &AppState,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let now = Utc::now();
    let limit = parse_ranking_limit(req);
    let sections = parse_dashboard_chart_sections(req);

    let need_clients = sections.contains("traffic")
        || sections.contains("latency")
        || sections.contains("latency_jitter")
        || sections.contains("packet_loss");
    let client_list = if need_clients {
        state
            .clients
            .get_all_client_basic_info()
            .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?
    } else {
        Vec::new()
    };
    let ping_tasks = if sections.contains("latency")
        || sections.contains("latency_jitter")
        || sections.contains("packet_loss")
    {
        load_all_ping_tasks(&state.db).unwrap_or_default()
    } else {
        Vec::new()
    };

    let traffic = if sections.contains("traffic") {
        match load_dashboard_traffic_summary(state, &client_list, now, limit, true).await {
            Ok(s) => s,
            Err(e) => DashboardTrafficSummary {
                today_up: 0,
                today_down: 0,
                today_billable: 0,
                period_up: 0,
                period_down: 0,
                period_billable: 0,
                period_days: 0,
                daily_average_up: 0,
                daily_average_down: 0,
                daily_average_billable: 0,
                hourly: Vec::new(),
                daily: Vec::new(),
                ranking: Vec::new(),
                history_ready: false,
                error: e,
            },
        }
    } else {
        DashboardTrafficSummary {
            today_up: 0,
            today_down: 0,
            today_billable: 0,
            period_up: 0,
            period_down: 0,
            period_billable: 0,
            period_days: 0,
            daily_average_up: 0,
            daily_average_down: 0,
            daily_average_billable: 0,
            hourly: Vec::new(),
            daily: Vec::new(),
            ranking: Vec::new(),
            history_ready: false,
            error: String::new(),
        }
    };

    let mut latency = if sections.contains("latency") {
        match load_dashboard_latency(state, &client_list, &ping_tasks, now, limit).await {
            Ok(l) => l,
            Err(e) => DashboardLatencySummary {
                targets: ping_tasks.len(),
                error: e,
                ..Default::default()
            },
        }
    } else {
        DashboardLatencySummary {
            targets: ping_tasks.len(),
            ..Default::default()
        }
    };
    if sections.contains("latency_jitter") {
        match load_dashboard_latency_jitter(state, &client_list, &ping_tasks, now, limit).await {
            Ok(j) => latency.jitter_ranking = j,
            Err(e) => latency.jitter_error = e,
        }
    }

    let packet_loss = if sections.contains("packet_loss") {
        match load_dashboard_packet_loss(state, &client_list, &ping_tasks, now, limit).await {
            Ok(p) => p,
            Err(e) => DashboardPacketLossSummary {
                window_minutes: 15,
                ranking: Vec::new(),
                error: e,
            },
        }
    } else {
        DashboardPacketLossSummary {
            window_minutes: 15,
            ranking: Vec::new(),
            error: String::new(),
        }
    };

    Ok(json!({
        "traffic": traffic,
        "latency": latency,
        "packet_loss": packet_loss,
        "generated_at": now,
    }))
}

async fn handle_admin_get_dashboard_alert_items(
    state: &AppState,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let kind = req
        .get_param_str("kind")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if !matches!(
        kind.as_str(),
        "offline" | "resource" | "latency_loss" | "traffic" | "return_route" | "billing"
    ) {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "unsupported dashboard alert kind",
            None,
        ));
    }
    let now = Utc::now();
    let items = crate::web::rpc_s3::build_dashboard_alert_items(state, &kind, now)
        .await
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    Ok(json!({
        "kind": kind,
        "items": items,
        "generated_at": now,
    }))
}

async fn handle_admin_get_client_traffic_daily(
    state: &AppState,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let uuid = req.get_param_str("uuid").unwrap_or_default();
    if uuid.is_empty() {
        return Err(JsonRpcError::new(INVALID_PARAMS, "UUID is required", None));
    }
    let list = state
        .clients
        .get_client_basic_info_by_uuids(&[uuid])
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    if list.is_empty() {
        return Err(JsonRpcError::new(INVALID_PARAMS, "client not found", None));
    }
    let traffic_limit_type = list[0].traffic_limit_type.clone();
    let summary = load_dashboard_traffic_summary(state, &list, Utc::now(), 1, false)
        .await
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    Ok(json!({
        "daily": summary.daily,
        "today_up": summary.today_up,
        "today_down": summary.today_down,
        "today_billable": summary.today_billable,
        "history_ready": summary.history_ready,
        "traffic_limit_type": traffic_limit_type,
    }))
}

async fn handle_admin_get_dashboard_traffic_day(
    state: &AppState,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let raw_day = req
        .get_param_str("day")
        .unwrap_or_default()
        .trim()
        .to_string();
    if raw_day.is_empty() {
        return Err(JsonRpcError::new(INVALID_PARAMS, "day is required", None));
    }
    let parsed_date = NaiveDate::parse_from_str(&raw_day, "%Y-%m-%d")
        .map_err(|_| JsonRpcError::new(INVALID_PARAMS, "invalid day", None))?;
    let tz = load_dashboard_timezone(state);
    let day_utc = timeutil::local_midnight_utc(tz, parsed_date);

    let now = Utc::now();
    let today = timeutil::day_start_utc_in(tz, now);
    let start = timeutil::add_days_in(tz, today, -(DASHBOARD_HISTORY_DAYS - 1));
    if day_utc < start || day_utc > today {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "day is outside the dashboard window",
            None,
        ));
    }

    let key = timeutil::format_date_in(tz, day_utc);
    if day_utc == today {
        let cached = {
            let g = state.dashboard_today_cache.lock().unwrap();
            g.as_ref().and_then(|(k, at, items)| {
                if k == &key
                    && !items.is_empty()
                    && (now - *at).num_seconds() <= DASHBOARD_TODAY_CACHE_TTL_SECS
                {
                    Some(items.clone())
                } else {
                    None
                }
            })
        };
        if let Some(items) = cached {
            return Ok(json!({
                "day": key,
                "items": items,
                "generated_at": now,
            }));
        }
    }

    let mut client_list = state
        .clients
        .get_all_client_basic_info()
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    client_list.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.uuid.cmp(&b.uuid)));

    let usage: HashMap<String, Usage> = if day_utc == today {
        let ids: Vec<String> = client_list.iter().map(|c| c.uuid.clone()).collect();
        let (u, _) = state
            .traffic_ledger
            .metric_usage_by_hour_batch(&state.metrics, &ids, today, now)
            .await
            .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
        u
    } else {
        state
            .db
            .with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT client, up_bytes, down_bytes FROM traffic_daily_ledgers WHERE day = ?1",
                )?;
                let rows = stmt.query_map(params![key], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        Usage {
                            up: r.get::<_, i64>(1)?,
                            down: r.get::<_, i64>(2)?,
                        },
                    ))
                })?;
                let mut map = HashMap::new();
                for r in rows {
                    let (k, v) = r?;
                    map.insert(k, v);
                }
                Ok(map)
            })
            .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?
    };

    let adjustments: HashMap<String, SignedUsage> = state
        .traffic_ledger
        .daily_adjustments(day_utc, timeutil::add_days_in(tz, day_utc, 1))
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;

    let items: Vec<DashboardTrafficRankItem> = client_list
        .iter()
        .map(|c| {
            let adj_key = format!("{}\x00{}", c.uuid, key);
            let adj = adjustments.get(&adj_key).copied().unwrap_or_default();
            let applied = apply_adjustment(usage.get(&c.uuid).copied().unwrap_or_default(), adj);
            let billable = billable_usage(&c.traffic_limit_type, applied.up, applied.down);
            let mut item = rank_item_for_client(c, applied.up, applied.down, billable);
            item.detail_url = server_detail_url(state, &c.uuid);
            item
        })
        .collect();

    Ok(json!({
        "day": key,
        "items": items,
        "generated_at": now,
    }))
}

// --- Admin Metric Definition Update ---

async fn handle_admin_update_metric_definition(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    #[derive(Deserialize)]
    struct Params {
        name: String,
        retention_days: i32,
    }
    let mut params: Params =
        serde_json::from_value(req.params.clone().unwrap_or(Value::Null)).map_err(|e| {
            JsonRpcError::new(INVALID_PARAMS, format!("Invalid request body: {e}"), None)
        })?;
    params.name = params.name.trim().to_string();
    if params.name.is_empty() {
        return Err(JsonRpcError::new(INVALID_PARAMS, "name is required", None));
    }
    if params.retention_days < 0 {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "retention_days must be a non-negative integer",
            None,
        ));
    }
    let store = state
        .metrics
        .require_store()
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    let def = store
        .set_metric_retention(&params.name, params.retention_days)
        .await
        .map_err(|e| {
            if e.contains("not found") {
                JsonRpcError::new(INVALID_PARAMS, format!("metric not found: {}", params.name), None)
            } else {
                JsonRpcError::new(
                    INTERNAL_ERROR,
                    format!("Failed to update metric definition: {e}"),
                    None,
                )
            }
        })?;

    if params.retention_days == 0 {
        state
            .metrics
            .delete_metric_data_if_disabled_async(params.name.clone());
    }

    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "info",
        "audit.metric_definition",
        &[("name", &params.name)],
    );
    Ok(metric_definition_json(&def))
}

// --- Admin GeoIP, Cloudflared, Self-Update ---

async fn handle_admin_test_geoip(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let mut ip_str = req.get_param_str("ip").unwrap_or_default();
    if ip_str.is_empty() {
        ip_str = meta.remote_ip.clone();
    }
    if !state
        .config
        .get_bool_no_write(config::GEO_IP_ENABLED_KEY, false)
    {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "GeoIP is not enabled in the configuration.",
            None,
        ));
    }
    let ip: IpAddr = ip_str
        .trim()
        .parse()
        .map_err(|_| JsonRpcError::new(INVALID_PARAMS, "Invalid IP address", None))?;
    let record = state.geoip.get_geo_info(ip).await.map_err(|e| {
        JsonRpcError::new(
            INTERNAL_ERROR,
            format!("Failed to get GeoIP record: {e}"),
            None,
        )
    })?;
    Ok(serde_json::to_value(record).unwrap_or(Value::Null))
}

async fn handle_admin_stop_cloudflared(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let current_password = req.get_param_str("current_password").unwrap_or_default();
    let confirm_text = req.get_param_str("confirm_text").unwrap_or_default();
    let disable_pw = state
        .config
        .get_bool_no_write(config::DISABLE_PASSWORD_LOGIN_KEY, false);
    if !disable_pw {
        if meta.user_uuid.is_empty() {
            return Err(JsonRpcError::new(UNAUTHENTICATED, "Unauthorized.", None));
        }
        let _user = state
            .accounts
            .get_user_by_uuid(&meta.user_uuid)
            .map_err(|_| {
                JsonRpcError::new(UNAUTHENTICATED, "Failed to verify current user", None)
            })?;
        if current_password.trim().is_empty() {
            return Err(JsonRpcError::new(
                INVALID_PARAMS,
                "Current password is required",
                None,
            ));
        }
        if state
            .accounts
            .verify_password_for_uuid(&meta.user_uuid, &current_password)
            .is_err()
        {
            return Err(JsonRpcError::new(
                UNAUTHENTICATED,
                "Current password is incorrect",
                None,
            ));
        }
    } else if confirm_text.trim() != CLOUDFLARED_STOP_CONFIRM_TEXT {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "Type STOP CLOUDFLARED to confirm stopping cloudflared",
            None,
        ));
    }

    state.cloudflared.stop().await.map_err(|e| {
        JsonRpcError::new(
            INTERNAL_ERROR,
            format!("Failed to stop cloudflared: {e}"),
            None,
        )
    })?;
    auditlog::event(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "warn",
        "audit.cloudflare_stop",
        None,
    );
    Ok(serde_json::to_value(state.cloudflared.status()).unwrap_or(Value::Null))
}

fn resolve_self_update_capability(state: &AppState) -> selfupdate::Capability {
    let mut cap = selfupdate::detect_capability();
    if !cap.supported {
        return cap;
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    if !selfupdate::configured_database_within(&state.db.db_path, &state.db.data_dir, &cwd) {
        cap.supported = false;
        cap.reason = "unsupported_layout".to_string();
        return cap;
    }
    let cfg: MetricStoreConfig = state.metrics.load_config();
    if metricstore::resolve_driver_from_config(&cfg.driver, &cfg.dsn) != Driver::SQLite {
        cap.supported = false;
        cap.reason = "external_metric_database".to_string();
        return cap;
    }
    if !selfupdate::path_within_data(&cfg.dsn, &state.db.data_dir, &cwd) {
        cap.supported = false;
        cap.reason = "metrics_database_outside_data_directory".to_string();
    }
    cap
}

async fn handle_admin_start_self_update(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let version = req.get_param_str("version").unwrap_or_default();
    let version_hash = req.get_param_str("version_hash").unwrap_or_default();
    let cap = resolve_self_update_capability(state);
    if !cap.supported {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            format!("Self update is unavailable: {}", cap.reason),
            Some(serde_json::to_value(cap).unwrap_or(Value::Null)),
        ));
    }
    let active_listen = state.http_listen.lock().unwrap().clone();
    let result = selfupdate::prepare_and_launch_with_context(
        &version,
        &version_hash,
        Some(&active_listen),
        Some(&state.db.db_path),
    )
        .await
        .map_err(|e| {
            JsonRpcError::new(
                INTERNAL_ERROR,
                format!("Failed to prepare update: {e}"),
                None,
            )
        })?;
    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "warn",
        "audit.self_update",
        &[("version", &version), ("hash", &version_hash)],
    );
    Ok(serde_json::to_value(result).unwrap_or(Value::Null))
}
