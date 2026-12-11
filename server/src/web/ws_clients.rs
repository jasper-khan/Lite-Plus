use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use rusqlite::params;
use serde::Serialize;
use serde_json::json;

use crate::protocol::v2;
use crate::web::auth::get_cookie;
use crate::web::security::ws_origin_allowed;
use crate::web::state::AppState;

const WS_CLIENTS_SNAPSHOT_TTL: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SnapshotKey {
    cache_gen: u64,
    is_login: bool,
    group: String,
}

struct SnapshotEntry {
    payload: String,
    expires: Instant,
}

#[derive(Default)]
pub struct WsClientsSnapshotCache {
    entries: Mutex<HashMap<SnapshotKey, SnapshotEntry>>,
}

impl WsClientsSnapshotCache {
    pub fn new() -> Self {
        Self::default()
    }
}

#[derive(Debug, Serialize)]
struct WsClientsPayload {
    online: Vec<String>,
    data: HashMap<String, v2::Report>,
}

pub async fn get_clients_ws(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Query(query): Query<HashMap<String, String>>,
    ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Response {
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

    if !ws_origin_allowed(&headers, peer.map(|Extension(c)| c.0), &state.config) {
        return (
            StatusCode::FORBIDDEN,
            axum::Json(json!({"status": "error", "error": "WebSocket origin not allowed"})),
        )
            .into_response();
    }

    let is_login = get_cookie(&headers, "session_token")
        .filter(|s| !s.is_empty())
        .and_then(|session| state.accounts.get_session(&session).ok())
        .filter(|uuid| !uuid.is_empty())
        .and_then(|uuid| state.accounts.get_user_by_uuid(&uuid).ok())
        .is_some();

    let group = query
        .get("group")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    upgrade.on_upgrade(move |socket| handle_clients_ws(socket, state, is_login, group))
}

async fn handle_clients_ws(
    mut socket: WebSocket,
    state: Arc<AppState>,
    is_login: bool,
    group: String,
) {
    while let Some(Ok(msg)) = socket.recv().await {
        let text = match msg {
            Message::Text(t) => t.to_string(),
            Message::Binary(b) => String::from_utf8_lossy(&b).to_string(),
            Message::Ping(_) | Message::Pong(_) => continue,
            Message::Close(_) => return,
        };

        if text == "get" {
            match get_cached_snapshot(&state, is_login, &group).await {
                Ok(payload) => {
                    if socket.send(Message::Text(payload.into())).await.is_err() {
                        return;
                    }
                }
                Err(e) => {
                    let err_json = json!({"status": "error", "error": e}).to_string();
                    if socket.send(Message::Text(err_json.into())).await.is_err() {
                        return;
                    }
                }
            }
            continue;
        }

        if let Some(rest) = text.strip_prefix("get ") {
            let target_uuid = rest.trim();
            match build_payload(&state, is_login, &group, target_uuid).await {
                Ok(payload) => {
                    let encoded = json!({"status": "success", "data": payload}).to_string();
                    if socket.send(Message::Text(encoded.into())).await.is_err() {
                        return;
                    }
                }
                Err(e) => {
                    let err_json = json!({"status": "error", "error": e}).to_string();
                    if socket.send(Message::Text(err_json.into())).await.is_err() {
                        return;
                    }
                }
            }
            continue;
        }

        let err_json = json!({"status": "error", "error": "Invalid message"}).to_string();
        if socket.send(Message::Text(err_json.into())).await.is_err() {
            return;
        }
    }
}

async fn get_cached_snapshot(
    state: &AppState,
    is_login: bool,
    group: &str,
) -> Result<String, String> {
    let key = SnapshotKey {
        cache_gen: state.clients.cache_generation(),
        is_login,
        group: group.to_string(),
    };
    let now = Instant::now();
    {
        let cache = state.ws_clients_cache.entries.lock().unwrap();
        if let Some(entry) = cache.get(&key) {
            if now < entry.expires {
                return Ok(entry.payload.clone());
            }
        }
    }

    let payload = build_payload(state, is_login, group, "").await?;
    let encoded = serde_json::to_string(&json!({"status": "success", "data": payload}))
        .map_err(|e| e.to_string())?;

    {
        let mut cache = state.ws_clients_cache.entries.lock().unwrap();
        if cache.len() >= 32 {
            cache.retain(|_, v| now < v.expires);
            if cache.len() >= 32 {
                cache.clear();
            }
        }
        cache.insert(
            key,
            SnapshotEntry {
                payload: encoded.clone(),
                expires: Instant::now() + WS_CLIENTS_SNAPSHOT_TTL,
            },
        );
    }
    Ok(encoded)
}

async fn build_payload(
    state: &AppState,
    is_login: bool,
    group: &str,
    target_uuid: &str,
) -> Result<WsClientsPayload, String> {
    let need_hidden = !is_login;
    let need_group = !group.is_empty();
    let (hidden_set, group_set) =
        load_hidden_and_group_sets(state, need_hidden, need_group, group, target_uuid)?;

    let mut online = Vec::new();
    for uuid in state.agent_hub.get_all_online_uuids() {
        if need_hidden && hidden_set.contains(&uuid) {
            continue;
        }
        if need_group && !group_set.contains(&uuid) {
            continue;
        }
        if !target_uuid.is_empty() && uuid != target_uuid {
            continue;
        }
        online.push(uuid);
    }

    let calibrated = state
        .traffic_ledger
        .current_calibrated_cycle_usages(&state.metrics, Utc::now())
        .await
        .unwrap_or_default();

    let mut data = HashMap::new();
    for (uuid, mut report) in state.agent_hub.get_latest_reports() {
        if need_hidden && hidden_set.contains(&uuid) {
            continue;
        }
        if need_group && !group_set.contains(&uuid) {
            continue;
        }
        if !target_uuid.is_empty() && uuid != target_uuid {
            continue;
        }
        report.uuid.clear();
        if report.cpu.usage == 0.0 {
            report.cpu.usage = 0.01;
        }
        if let Some(usage) = calibrated.get(&uuid) {
            report.network.total_up = usage.up;
            report.network.total_down = usage.down;
        }
        data.insert(uuid, report);
    }

    Ok(WsClientsPayload { online, data })
}

fn load_hidden_and_group_sets(
    state: &AppState,
    need_hidden: bool,
    need_group: bool,
    group: &str,
    target_uuid: &str,
) -> Result<(HashSet<String>, HashSet<String>), String> {
    let mut hidden_set = HashSet::new();
    let mut group_set = HashSet::new();
    if !need_hidden && !need_group {
        return Ok((hidden_set, group_set));
    }
    // Fail-closed: never suppress DB errors when filtering hidden nodes for guests.
    state
        .db
        .with_conn(|conn| {
            if !target_uuid.is_empty() {
                let mut stmt = conn.prepare(
                    "SELECT uuid, hidden, \"group\" FROM clients WHERE uuid = ?1",
                )?;
                let rows = stmt.query_map(params![target_uuid], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1).unwrap_or(0) != 0,
                        r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    ))
                })?;
                for row in rows {
                    let (uuid, hidden, grp) = row?;
                    if need_hidden && hidden {
                        hidden_set.insert(uuid.clone());
                    }
                    if need_group && grp == group {
                        group_set.insert(uuid);
                    }
                }
            } else {
                let mut stmt = conn.prepare(
                    "SELECT uuid, hidden, \"group\" FROM clients WHERE hidden = 1 OR \"group\" = ?1",
                )?;
                let rows = stmt.query_map(params![group], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1).unwrap_or(0) != 0,
                        r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    ))
                })?;
                for row in rows {
                    let (uuid, hidden, grp) = row?;
                    if need_hidden && hidden {
                        hidden_set.insert(uuid.clone());
                    }
                    if need_group && grp == group {
                        group_set.insert(uuid);
                    }
                }
            }
            Ok(())
        })
        .map_err(|e| format!("failed to load client visibility: {e}"))?;
    Ok((hidden_set, group_set))
}
