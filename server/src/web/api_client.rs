use std::io::Read;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Extension, State};
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use flate2::read::GzDecoder;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};

use crate::database::config;
use crate::database::models::PingRecord;
use crate::protocol::v2;
use crate::utils::geoip::get_region_unicode_emoji;
use crate::utils::log;
use crate::web::agent::AgentConn;
use crate::web::auth::AuthContext;
use crate::web::state::AppState;

const WEBSOCKET_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_RPC_BODY_BYTES: usize = 16 * 1024 * 1024;
const PING_RESULT_LOOKBACK_HOURS: i64 = 6;

pub async fn upload_v2_rpc(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    let is_gzip = req
        .headers()
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("gzip"))
        .unwrap_or(false);

    let raw_bytes = match to_bytes(req.into_body(), MAX_RPC_BODY_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(v2::Response::error(
                    None,
                    -32700,
                    "invalid body",
                    Some(Value::String(e.to_string())),
                )),
            )
                .into_response();
        }
    };

    let body_bytes = if is_gzip {
        let mut decoder = GzDecoder::new(&raw_bytes[..]);
        let mut out = Vec::new();
        if let Err(e) = decoder
            .by_ref()
            .take((MAX_RPC_BODY_BYTES + 1) as u64)
            .read_to_end(&mut out)
        {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(v2::Response::error(
                    None,
                    -32700,
                    "invalid compressed body",
                    Some(Value::String(e.to_string())),
                )),
            )
                .into_response();
        }
        if out.len() > MAX_RPC_BODY_BYTES {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(v2::Response::error(
                    None,
                    -32700,
                    "compressed body too large",
                    None,
                )),
            )
                .into_response();
        }
        out
    } else {
        raw_bytes.to_vec()
    };

    let rpc_req: v2::Request = match serde_json::from_slice(&body_bytes) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(v2::Response::error(
                    None,
                    -32700,
                    "parse error",
                    Some(Value::String(e.to_string())),
                )),
            )
                .into_response();
        }
    };

    let uuid = auth.principal.client_uuid.clone();
    if uuid.is_empty() {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(v2::Response::error(rpc_req.id, -32001, "invalid token", None)),
        )
            .into_response();
    }

    let resp = handle_v2_rpc(&state, &uuid, &auth.remote_ip, rpc_req, true, true).await;
    let status = if resp.error.is_some() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    (status, axum::Json(resp)).into_response()
}

pub async fn ws_v2_rpc(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    headers: HeaderMap,
    ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Response {
    // AllowAgentWebSocket: Agent WS connections must not send an Origin header.
    if headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(|s| !s.is_empty())
        .unwrap_or(false)
    {
        return (
            StatusCode::FORBIDDEN,
            axum::Json(json!({"status": "error", "error": "WebSocket origin not allowed"})),
        )
            .into_response();
    }
    let upgrade = match ws {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(json!({"status": "error", "error": "Require WebSocket upgrade"})),
            )
                .into_response();
        }
    };
    let uuid = auth.principal.client_uuid.clone();
    let remote_ip = auth.remote_ip.clone();
    upgrade.on_upgrade(move |socket| handle_ws_v2_session(socket, state, uuid, remote_ip))
}

async fn handle_ws_v2_session(
    socket: WebSocket,
    state: Arc<AppState>,
    uuid: String,
    remote_ip: String,
) {
    let (mut sink, mut stream) = socket.split();

    if uuid.is_empty() {
        let err_resp = v2::Response::error(None, -32001, "invalid token", None);
        if let Ok(txt) = serde_json::to_string(&err_resp) {
            let _ = sink.send(Message::Text(txt.into())).await;
        }
        return;
    }

    let conn_id = state.agent_hub.next_conn_id();
    let (conn, mut out_rx, mut close_rx) = AgentConn::new(conn_id);
    let blocked = state.metrics.entity_writes_blocked(&uuid);
    if !state.agent_hub.set_connected_client(&uuid, Arc::clone(&conn), blocked) {
        return;
    }
    state.agent_hub.clear_post_presence(&uuid);
    state.notifier.notify_online_async(&uuid, conn_id);

    // Sync firewall, service protection & pending nodemgt commands immediately on agent connect
    state.firewall.sync_on_connect(&uuid);
    state.protection.sync_on_connect(&uuid);
    let _ = state.nodemgt_control.push_pending(&uuid);

    // Push any queued v2 events immediately on connect
    if !push_queued_v2_events(&state, &conn, &uuid) {
        state.agent_hub.delete_client_conditionally(&uuid, conn_id);
        if let Some(live_id) = state.agent_hub.active_connection_id(&uuid) {
            state.notifier.rebind_online_connection(&uuid, conn_id, live_id);
        } else {
            state.notifier.offline_notification(&uuid, conn_id);
        }
        return;
    }

    // Spawn writer task forwarding AgentConn messages + closing on signal
    let writer = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                res = close_rx.changed() => {
                    if res.is_err() {
                        break;
                    }
                    if *close_rx.borrow() {
                        // Drain queued frames (e.g. firewall clear on removeClient) before closing.
                        out_rx.close();
                        let mut sink_ok = true;
                        while let Ok(txt) = out_rx.try_recv() {
                            if sink.send(Message::Text(txt.into())).await.is_err() {
                                sink_ok = false;
                                break;
                            }
                        }
                        if sink_ok {
                            let _ = sink.send(Message::Close(None)).await;
                        }
                        break;
                    }
                }
                msg = out_rx.recv() => {
                    match msg {
                        Some(txt) => {
                            if sink.send(Message::Text(txt.into())).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
            }
        }
    });

    loop {
        let next = tokio::time::timeout(WEBSOCKET_IDLE_TIMEOUT, stream.next()).await;
        let msg = match next {
            Ok(Some(Ok(m))) => m,
            Ok(Some(Err(e))) => {
                log::warn("client-api", &format!("Client {uuid} v2 connection error: {e}"));
                break;
            }
            Ok(None) | Err(_) => break,
        };

        match msg {
            Message::Text(txt) => {
                let trimmed = txt.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let rpc_req: v2::Request = match serde_json::from_str(trimmed) {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = conn.send_json(&v2::Response::error(
                            None,
                            -32700,
                            "parse error",
                            Some(Value::String(e.to_string())),
                        ));
                        continue;
                    }
                };
                let has_id = rpc_req.id.is_some();
                let resp = handle_v2_rpc(&state, &uuid, &remote_ip, rpc_req, false, false).await;
                if has_id && conn.send_json(&resp).is_err() {
                    break;
                }
            }
            Message::Binary(bin) => {
                let trimmed = String::from_utf8_lossy(&bin);
                let trimmed = trimmed.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let rpc_req: v2::Request = match serde_json::from_str(trimmed) {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = conn.send_json(&v2::Response::error(
                            None,
                            -32700,
                            "parse error",
                            Some(Value::String(e.to_string())),
                        ));
                        continue;
                    }
                };
                let has_id = rpc_req.id.is_some();
                let resp = handle_v2_rpc(&state, &uuid, &remote_ip, rpc_req, false, false).await;
                if has_id && conn.send_json(&resp).is_err() {
                    break;
                }
            }
            Message::Ping(_) | Message::Pong(_) => {
                // Axum automatically sends Pong for Ping frames; timeout is reset on next loop iteration.
            }
            Message::Close(_) => break,
        }
    }

    conn.close();
    writer.abort();
    state.agent_hub.delete_client_conditionally(&uuid, conn_id);
    if let Some(live_id) = state.agent_hub.active_connection_id(&uuid) {
        state.notifier.rebind_online_connection(&uuid, conn_id, live_id);
    } else {
        state.notifier.offline_notification(&uuid, conn_id);
    }
}

fn push_queued_v2_events(state: &AppState, conn: &AgentConn, uuid: &str) -> bool {
    let events = state.agent_hub.take_v2_events(uuid, &[], 0);
    if events.is_empty() {
        return true;
    }
    let mut ack_ids = Vec::with_capacity(events.len());
    for event in events {
        let id = if event.method == v2::METHOD_AGENT_CONFIG {
            Some(Value::String(event.id.clone()))
        } else {
            None
        };
        let payload = v2::Request {
            jsonrpc: v2::VERSION.to_string(),
            method: event.method.clone(),
            params: event.params.clone(),
            id,
        };
        if let Err(e) = conn.send_json(&payload) {
            state.agent_hub.ack_v2_events(uuid, &ack_ids);
            log::error(
                "client-api",
                &format!("failed to push queued v2 event {} to client {uuid}: {e}", event.id),
            );
            return false;
        }
        if event.method == v2::METHOD_AGENT_CONFIG {
            if let Some(ref p) = event.params {
                if let Ok(cfg) = serde_json::from_value::<v2::ConfigParams>(p.clone()) {
                    if let Err(e) = state
                        .clients
                        .mark_deployment_config_sent(uuid, cfg.revision)
                    {
                        log::error(
                            "client-api",
                            &format!("failed to mark queued config sent for client {uuid}: {e}"),
                        );
                    }
                }
            }
            continue;
        }
        ack_ids.push(event.id);
    }
    state.agent_hub.ack_v2_events(uuid, &ack_ids);
    true
}

pub async fn handle_v2_rpc(
    state: &Arc<AppState>,
    uuid: &str,
    fallback_ip: &str,
    req: v2::Request,
    allow_wait: bool,
    mark_presence: bool,
) -> v2::Response {
    if req.jsonrpc != v2::VERSION {
        return v2::Response::error(req.id, -32600, "invalid jsonrpc version", None);
    }

    match req.method.as_str() {
        v2::METHOD_AGENT_REPORT => {
            let params: v2::ReportParams = match bind_params(req.params) {
                Ok(p) => p,
                Err(e) => {
                    return v2::Response::error(
                        req.id,
                        -32602,
                        "invalid report params",
                        Some(Value::String(e)),
                    );
                }
            };
            if let Err(e) = ingest_report(state, uuid, params.report, mark_presence).await {
                return v2::Response::error(
                    req.id,
                    -32000,
                    "failed to save report",
                    Some(Value::String(e)),
                );
            }
            let events = state
                .agent_hub
                .take_v2_events(uuid, &params.ack_event_ids, 8);
            v2::Response::success(req.id, json!({ "status": "success", "events": events }))
        }
        v2::METHOD_AGENT_BASIC_INFO => {
            let params: v2::BasicInfoParams = match bind_params(req.params) {
                Ok(p) => p,
                Err(e) => {
                    return v2::Response::error(
                        req.id,
                        -32602,
                        "invalid basic info params",
                        Some(Value::String(e)),
                    );
                }
            };
            if let Err(e) = ingest_basic_info(state, uuid, params.info, fallback_ip).await {
                return v2::Response::error(
                    req.id,
                    -32000,
                    "failed to save basic info",
                    Some(Value::String(e)),
                );
            }
            if let Some(cfg_state) = params.config_state {
                if let Err(e) = state
                    .clients
                    .adopt_deployment_runtime_config(uuid, &params.platform, &cfg_state)
                {
                    return v2::Response::error(
                        req.id,
                        -32000,
                        "failed to synchronize agent config",
                        Some(Value::String(e)),
                    );
                }
            }
            if let Some(cfg_result) = params.config_result {
                if let Err(e) = state
                    .clients
                    .complete_deployment_config(uuid, &cfg_result)
                {
                    return v2::Response::error(
                        req.id,
                        -32000,
                        "failed to save config result",
                        Some(Value::String(e)),
                    );
                }
                if !cfg_result.event_id.is_empty() {
                    state
                        .agent_hub
                        .ack_v2_events(uuid, &[cfg_result.event_id]);
                }
            }
            let mut result = json!({ "status": "success" });
            match state.clients.runtime_config_for_agent(uuid) {
                Ok(Some(runtime_cfg)) => {
                    result["config"] = serde_json::to_value(runtime_cfg).unwrap_or(Value::Null);
                }
                Ok(None) => {
                    result["request_config_state"] = Value::Bool(true);
                }
                Err(e) => {
                    return v2::Response::error(
                        req.id,
                        -32000,
                        "failed to load agent config",
                        Some(Value::String(e)),
                    );
                }
            }
            v2::Response::success(req.id, result)
        }
        v2::METHOD_AGENT_CONFIG_RESULT => {
            let params: v2::ConfigResultParams = match bind_params(req.params) {
                Ok(p) => p,
                Err(e) => {
                    return v2::Response::error(
                        req.id,
                        -32602,
                        "invalid config result params",
                        Some(Value::String(e)),
                    );
                }
            };
            if let Err(e) = state.clients.complete_deployment_config(uuid, &params) {
                return v2::Response::error(
                    req.id,
                    -32000,
                    "failed to save config result",
                    Some(Value::String(e)),
                );
            }
            if !params.event_id.is_empty() {
                state.agent_hub.ack_v2_events(uuid, &[params.event_id]);
            }
            v2::Response::success(req.id, json!({ "status": "success" }))
        }
        v2::METHOD_AGENT_PING_RESULT => {
            let params: v2::PingResultParams = match bind_params(req.params) {
                Ok(p) => p,
                Err(e) => {
                    return v2::Response::error(
                        req.id,
                        -32602,
                        "invalid ping result params",
                        Some(Value::String(e)),
                    );
                }
            };
            let rec = PingRecord {
                client: uuid.to_string(),
                task_id: params.task_id,
                value: params.latency_ms(),
                time: ping_result_time(params.finished_at),
            };
            if let Err(e) = state.ping_tasks.save_ping_record(rec).await {
                return v2::Response::error(
                    req.id,
                    -32000,
                    "failed to save ping result",
                    Some(Value::String(e)),
                );
            }
            v2::Response::success(req.id, json!({ "status": "success" }))
        }
        v2::METHOD_AGENT_TASK_RESULT => {
            let params: v2::TaskResultParams = match bind_params(req.params) {
                Ok(p) => p,
                Err(e) => {
                    return v2::Response::error(
                        req.id,
                        -32602,
                        "invalid task result params",
                        Some(Value::String(e)),
                    );
                }
            };
            if params.task_id.is_empty() {
                return v2::Response::error(
                    req.id,
                    -32602,
                    "invalid task result params",
                    Some(Value::String("task_id is required".to_string())),
                );
            }
            let finished_at = if params.finished_at == DateTime::UNIX_EPOCH {
                Utc::now()
            } else {
                params.finished_at
            };
            let mcp_completed = state.mcp.complete_operation(&params.task_id, uuid, &params);
            let save_res = crate::database::tasks::save_incoming_task_result(
                &state.db,
                &params.task_id,
                uuid,
                &params.result,
                &params.status,
                params.exit_code,
                finished_at,
            );
            if let Err(err) = save_res {
                if !mcp_completed {
                    return v2::Response::error(
                        req.id,
                        -32000,
                        "failed to save task result",
                        Some(Value::String(err)),
                    );
                }
            }
            state
                .agent_hub
                .remove_v2_events_by_task_id(uuid, &params.task_id);
            v2::Response::success(req.id, json!({ "status": "success" }))
        }
        v2::METHOD_AGENT_ROUTE_RESULT => {
            let params: v2::RouteResultParams = match bind_params(req.params) {
                Ok(p) => p,
                Err(e) => {
                    return v2::Response::error(
                        req.id,
                        -32602,
                        "invalid route result params",
                        Some(Value::String(e)),
                    );
                }
            };
            if let Err(e) = state
                .return_route
                .save_return_route_result(uuid, params)
                .await
            {
                return v2::Response::error(
                    req.id,
                    -32000,
                    "failed to save route result",
                    Some(Value::String(e)),
                );
            }
            v2::Response::success(req.id, json!({ "status": "success" }))
        }
        v2::METHOD_AGENT_FIREWALL_RESULT => {
            let params: v2::FirewallResultParams = match bind_params(req.params) {
                Ok(p) => p,
                Err(e) => {
                    return v2::Response::error(
                        req.id,
                        -32602,
                        "invalid firewall result",
                        Some(Value::String(e)),
                    );
                }
            };
            state.firewall.complete_result(uuid, params);
            v2::Response::success(req.id, json!({ "status": "success" }))
        }
        v2::METHOD_AGENT_PROTECTION_RESULT => {
            let params: v2::ProtectionResultParams = match bind_params(req.params) {
                Ok(p) => p,
                Err(e) => {
                    return v2::Response::error(
                        req.id,
                        -32602,
                        "invalid protection result",
                        Some(Value::String(e)),
                    );
                }
            };
            state.protection.complete_result(uuid, params);
            v2::Response::success(req.id, json!({ "status": "success" }))
        }
        v2::METHOD_AGENT_PROTECTION_REPORT => {
            let params: v2::ProtectionReportParams = match bind_params(req.params) {
                Ok(p) => p,
                Err(e) => {
                    return v2::Response::error(
                        req.id,
                        -32602,
                        "invalid protection report",
                        Some(Value::String(e)),
                    );
                }
            };
            state.protection.complete_report(uuid, params);
            v2::Response::success(req.id, json!({ "status": "success" }))
        }
        v2::METHOD_NODEMGT_CONTROL_RESULT => {
            #[derive(serde::Deserialize, Default)]
            #[serde(default)]
            struct NodemgtControlResultParams {
                operation_id: String,
                status: String,
                error: String,
                fingerprint: String,
                csr_pem: String,
                cert_id: String,
                domain: String,
                issuer: String,
                not_after: String,
                latency_ms: i64,
                status_code: i32,
            }
            let params: NodemgtControlResultParams = match bind_params(req.params) {
                Ok(p) => p,
                Err(e) => {
                    return v2::Response::error(
                        req.id,
                        -32602,
                        "invalid nodemgt control result",
                        Some(Value::String(e)),
                    );
                }
            };
            let (handled, probe_res) = state.nodemgt_control.complete_probe(
                uuid,
                &params.operation_id,
                &params.status,
                &params.error,
                params.latency_ms,
                params.status_code,
            );
            if handled {
                return match probe_res {
                    Ok(()) => v2::Response::success(req.id, json!({ "status": "success" })),
                    Err(e) => v2::Response::error(
                        req.id,
                        -32000,
                        "failed to ack nodemgt probe",
                        Some(Value::String(e.to_string())),
                    ),
                };
            }
            let not_after = if params.not_after.trim().is_empty() {
                None
            } else {
                DateTime::parse_from_rfc3339(params.not_after.trim())
                    .ok()
                    .map(|dt| dt.with_timezone(&Utc))
            };
            match state
                .nodemgt_control
                .handle_result(crate::nodemgt::control::ControlResult {
                    node_uuid: uuid.to_string(),
                    operation_id: params.operation_id,
                    status: params.status,
                    error: params.error,
                    csr_pem: params.csr_pem,
                    cert_id: params.cert_id,
                    domain: params.domain,
                    fingerprint: params.fingerprint,
                    issuer: params.issuer,
                    not_after,
                })
                .await
            {
                Ok(()) => v2::Response::success(req.id, json!({ "status": "success" })),
                Err(e) => v2::Response::error(
                    req.id,
                    -32000,
                    "failed to ack nodemgt control",
                    Some(Value::String(e.to_string())),
                ),
            }
        }
        v2::METHOD_NODEMGT_USAGE => {
            #[derive(serde::Deserialize, Default)]
            #[serde(default)]
            struct NodemgtUsageParams {
                user_id: String,
                bytes: i64,
                batch_id: String,
            }
            let params: NodemgtUsageParams = match bind_params(req.params) {
                Ok(p) => p,
                Err(e) => {
                    return v2::Response::error(
                        req.id,
                        -32602,
                        "invalid nodemgt usage",
                        Some(Value::String(e)),
                    );
                }
            };
            match state.nodemgt_ops.record_usage_from_node(
                uuid,
                &params.user_id,
                params.bytes,
                &params.batch_id,
            ) {
                Ok(()) => v2::Response::success(req.id, json!({ "status": "success" })),
                Err(e) => v2::Response::error(
                    req.id,
                    -32000,
                    "failed to record nodemgt usage",
                    Some(Value::String(e.to_string())),
                ),
            }
        }
        v2::METHOD_NODEMGT_PRESENCE => {
            #[derive(serde::Deserialize, Default)]
            #[serde(default)]
            struct NodemgtPresenceParams {
                users: Vec<crate::nodemgt::store::UserPresence>,
            }
            let params: NodemgtPresenceParams = match bind_params(req.params) {
                Ok(p) => p,
                Err(e) => {
                    return v2::Response::error(
                        req.id,
                        -32602,
                        "invalid nodemgt presence",
                        Some(Value::String(e)),
                    );
                }
            };
            match state
                .nodemgt_ops
                .record_presence_from_node(uuid, &params.users)
            {
                Ok(()) => v2::Response::success(req.id, json!({ "status": "success" })),
                Err(e) => v2::Response::error(
                    req.id,
                    -32000,
                    "failed to record nodemgt presence",
                    Some(Value::String(e.to_string())),
                ),
            }
        }
        v2::METHOD_AGENT_PULL => {
            let params: v2::PullParams = match bind_params(req.params) {
                Ok(p) => p,
                Err(e) => {
                    return v2::Response::error(
                        req.id,
                        -32602,
                        "invalid pull params",
                        Some(Value::String(e)),
                    );
                }
            };
            ingest_capabilities(state, uuid, &params);
            let blocked = state.metrics.entity_writes_blocked(uuid);
            if mark_presence {
                state.agent_hub.refresh_post_presence(uuid, blocked);
            }
            state.protection.push_pending(uuid);
            let _ = state.nodemgt_control.push_pending(uuid);
            state.firewall.push_pending(uuid);
            let timeout = if allow_wait {
                Duration::from_secs(25)
            } else {
                Duration::ZERO
            };
            let events = state
                .agent_hub
                .wait_v2_events(uuid, &params.ack_event_ids, timeout, blocked)
                .await;
            v2::Response::success(req.id, json!({ "events": events }))
        }
        other => v2::Response::error(
            req.id,
            -32601,
            "method not found",
            Some(Value::String(other.to_string())),
        ),
    }
}

fn bind_params<T: serde::de::DeserializeOwned + Default>(raw: Option<Value>) -> Result<T, String> {
    match raw {
        None | Some(Value::Null) => Ok(T::default()),
        Some(v) => serde_json::from_value(v).map_err(|e| e.to_string()),
    }
}

async fn ingest_report(
    state: &Arc<AppState>,
    uuid: &str,
    mut report: v2::Report,
    mark_presence: bool,
) -> Result<(), String> {
    report.uuid = uuid.to_string();
    report.updated_at = Utc::now();
    crate::database::clients::report_verify(&report)?;
    let saved = state.metrics.write_report(report).await?;
    let blocked = state.metrics.entity_writes_blocked(uuid);
    state.agent_hub.record_report(saved, blocked);
    if mark_presence {
        state.agent_hub.refresh_post_presence(uuid, blocked);
    }
    Ok(())
}

async fn ingest_basic_info(
    state: &AppState,
    uuid: &str,
    mut info: serde_json::Map<String, Value>,
    fallback_ip: &str,
) -> Result<(), String> {
    let month_rotate = info.remove("month_rotate");
    info.remove("remote_control_protected");
    info.insert("uuid".to_string(), Value::String(uuid.to_string()));

    let has_ip = info
        .get("ipv4")
        .and_then(Value::as_str)
        .map(|s| !s.is_empty())
        .unwrap_or(false)
        || info
            .get("ipv6")
            .and_then(Value::as_str)
            .map(|s| !s.is_empty())
            .unwrap_or(false);
    if !has_ip {
        if let Ok(ip) = fallback_ip.trim().parse::<IpAddr>() {
            match ip {
                IpAddr::V4(_) => {
                    info.insert("ipv4".to_string(), Value::String(ip.to_string()));
                }
                IpAddr::V6(_) => {
                    info.insert("ipv6".to_string(), Value::String(ip.to_string()));
                }
            }
        }
    }

    if state
        .config
        .get_bool_no_write(config::GEO_IP_ENABLED_KEY, true)
    {
        for key in ["ipv4", "ipv6"] {
            let Some(ip_str) = info.get(key).and_then(Value::as_str) else {
                continue;
            };
            let Ok(ip) = ip_str.trim().parse::<IpAddr>() else {
                continue;
            };
            if let Ok(Some(geo)) = state.geoip.get_geo_info(ip).await {
                let emoji = get_region_unicode_emoji(&geo.iso_code);
                if !emoji.is_empty() {
                    info.insert("region".to_string(), Value::String(emoji));
                    break;
                }
            }
        }
    }

    state.clients.save_client_info(info)?;
    if let Some(mr) = month_rotate {
        state.clients.adopt_traffic_reset_day(uuid, &mr)?;
    }
    Ok(())
}

fn ingest_capabilities(state: &AppState, uuid: &str, params: &v2::PullParams) {
    let full = params
        .capabilities
        .iter()
        .any(|c| c == v2::CAPABILITY_MCP_FULL);
    let firewall = params
        .capabilities
        .iter()
        .any(|c| c == v2::CAPABILITY_FIREWALL);
    let protection = params
        .capabilities
        .iter()
        .any(|c| c == v2::CAPABILITY_SERVICE_PROTECTION);

    let mcp_ver = if full {
        params
            .capability_versions
            .get(v2::CAPABILITY_MCP_FULL)
            .copied()
            .unwrap_or(0)
    } else {
        0
    };
    let fw_ver = if firewall {
        params
            .capability_versions
            .get(v2::CAPABILITY_FIREWALL)
            .copied()
            .unwrap_or(0)
    } else {
        0
    };
    let prot_ver = if protection {
        params
            .capability_versions
            .get(v2::CAPABILITY_SERVICE_PROTECTION)
            .copied()
            .unwrap_or(0)
    } else {
        0
    };

    let _ = state.clients.set_mcp_capability(uuid, full, mcp_ver);
    let _ = state.clients.set_firewall_capability(uuid, firewall, fw_ver);
    let _ = state
        .clients
        .set_protection_capability(uuid, protection, prot_ver);
}

fn ping_result_time(finished_at: DateTime<Utc>) -> DateTime<Utc> {
    let now = Utc::now();
    if finished_at.timestamp() == 0 && finished_at.timestamp_subsec_nanos() == 0 {
        return now;
    }
    let candidate = finished_at.with_timezone(&Utc);
    if candidate > now + ChronoDuration::minutes(1)
        || now - candidate > ChronoDuration::hours(PING_RESULT_LOOKBACK_HOURS)
    {
        return now;
    }
    candidate
}
