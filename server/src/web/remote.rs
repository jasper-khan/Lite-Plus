use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Extension, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::response::Response;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, watch};

use crate::database::accounts::{session_lookup_key, AccountService};
use crate::database::auditlog;
use crate::database::clients::ClientService;
use crate::database::config::{self, ConfigStore};
use crate::database::dbcore::DbCore;
use crate::database::metricstore::MetricStoreService;
use crate::database::models::Client;
use crate::protocol::v2;
use crate::rpc::PrincipalType;
use crate::utils::random;
use crate::web::agent::AgentHub;
use crate::web::auth::{get_cookie, respond, respond_error, respond_success, AuthContext};
use crate::web::remotectl::{RemoteCtlError, SCOPE_REMOTE};
use crate::web::security;
use crate::web::state::AppState;

pub const LITE_REMOTE_SESSION_HEADER: &str = "x-lite-remote-session";
pub const LITE_REMOTE_TICKET_HEADER: &str = "x-lite-remote-ticket";

pub const PENDING_SESSION_TTL: Duration = Duration::from_secs(45);
pub const REMOTE_IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
pub const REMOTE_PING_INTERVAL: Duration = Duration::from_secs(15);
pub const REMOTE_MAX_DURATION: Duration = Duration::from_secs(6 * 3600);
pub const REMOTE_READ_LIMIT: usize = 2 << 20;
pub const MAX_REMOTE_SESSIONS: usize = 64;
pub const MAX_REMOTE_SESSIONS_PER_LOGIN: usize = 16;
pub const MCP_TERMINAL_OUTPUT_LIMIT: usize = 16 << 20;

pub const ERR_REMOTE_MANAGEMENT_DISABLED: &str = "站点未启用远程管理";
pub const ERR_AGENT_TOO_OLD: &str = "Agent 版本过旧，请升级";
pub const ERR_AGENT_REMOTE_DISABLED: &str = "节点未启用远程控制";
pub const ERR_REMOTE_ORIGIN_DENIED: &str = "Remote origin is not allowed";
pub const ERR_REMOTE_QUEUE_FULL: &str = "远程事件队列已满，请稍后重试";
pub const ERR_REMOTE_CLIENT_OFFLINE: &str = "Client is offline";
pub const ERR_REMOTE_SESSION_LIMIT: &str = "too many active remote sessions";
pub const ERR_LOGIN_SESSION_LIMIT: &str = "too many remote sessions for this login";
pub const ERR_MCP_TERMINAL_UNAUTHORIZED: &str = "MCP authorization is no longer valid for this node";

pub type McpLeaseValidator = Arc<dyn Fn(&str, &str, &str) -> bool + Send + Sync>;

pub fn remote_management_enabled(cfg: &ConfigStore) -> bool {
    cfg.get_bool_no_write(config::ALLOW_REMOTE_MANAGEMENT_KEY, false)
}

pub fn agent_remote_allowed(client: &Client) -> Result<(), &'static str> {
    if client.remote_protocol != 2 {
        return Err(ERR_AGENT_TOO_OLD);
    }
    if !client.remote_control_enabled {
        return Err(ERR_AGENT_REMOTE_DISABLED);
    }
    Ok(())
}

pub fn ensure_remote_allowed(cfg: &ConfigStore, client: &Client) -> Result<(), &'static str> {
    if !remote_management_enabled(cfg) {
        return Err(ERR_REMOTE_MANAGEMENT_DISABLED);
    }
    agent_remote_allowed(client)
}

fn remote_policy_status(err: &str) -> StatusCode {
    if err == ERR_REMOTE_MANAGEMENT_DISABLED
        || err == ERR_AGENT_REMOTE_DISABLED
        || err == ERR_AGENT_TOO_OLD
    {
        StatusCode::CONFLICT
    } else {
        StatusCode::FORBIDDEN
    }
}

struct SessionInner {
    browser_ticket: String,
    agent_ticket: String,
    browser_attached: bool,
    agent_attached: bool,
    pending_browser_ws: Option<WebSocket>,
    mcp_agent_tx: Option<mpsc::UnboundedSender<Message>>,
    close_tx: watch::Sender<bool>,
    expires_at: DateTime<Utc>,
    started_at: Option<DateTime<Utc>>,
    last_activity: DateTime<Utc>,
    last_browser_traffic: Option<DateTime<Utc>>,
    last_agent_traffic: Option<DateTime<Utc>>,
    closed: bool,
    mcp_out: Vec<u8>,
    mcp_base: usize,
    mcp_closed: bool,
}

struct RemoteSession {
    id: String,
    uuid: String,
    user_uuid: String,
    login_session: String,
    requester_ip: String,
    mcp: bool,
    lease_id: String,
    forward_started: AtomicBool,
    inner: Mutex<SessionInner>,
}

impl RemoteSession {
    fn new_browser(
        id: String,
        uuid: String,
        user_uuid: String,
        login_session: String,
        requester_ip: String,
        browser_ticket: String,
        agent_ticket: String,
        now: DateTime<Utc>,
    ) -> Self {
        let (close_tx, _) = watch::channel(false);
        Self {
            id,
            uuid,
            user_uuid,
            login_session: session_lookup_key(&login_session),
            requester_ip,
            mcp: false,
            lease_id: String::new(),
            forward_started: AtomicBool::new(false),
            inner: Mutex::new(SessionInner {
                browser_ticket,
                agent_ticket,
                browser_attached: false,
                agent_attached: false,
                pending_browser_ws: None,
                mcp_agent_tx: None,
                close_tx,
                expires_at: now + ChronoDuration::seconds(PENDING_SESSION_TTL.as_secs() as i64),
                started_at: None,
                last_activity: now,
                last_browser_traffic: None,
                last_agent_traffic: None,
                closed: false,
                mcp_out: Vec::new(),
                mcp_base: 0,
                mcp_closed: false,
            }),
        }
    }

    fn new_mcp(
        id: String,
        uuid: String,
        user_uuid: String,
        login_session: String,
        lease_id: String,
        agent_ticket: String,
        now: DateTime<Utc>,
        deadline: DateTime<Utc>,
    ) -> Self {
        let (close_tx, _) = watch::channel(false);
        Self {
            id,
            uuid,
            user_uuid,
            login_session: session_lookup_key(&login_session),
            requester_ip: String::new(),
            mcp: true,
            lease_id,
            forward_started: AtomicBool::new(false),
            inner: Mutex::new(SessionInner {
                browser_ticket: String::new(),
                agent_ticket,
                browser_attached: false,
                agent_attached: false,
                pending_browser_ws: None,
                mcp_agent_tx: None,
                close_tx,
                expires_at: deadline,
                started_at: None,
                last_activity: now,
                last_browser_traffic: None,
                last_agent_traffic: None,
                closed: false,
                mcp_out: Vec::new(),
                mcp_base: 0,
                mcp_closed: false,
            }),
        }
    }

    fn stale(&self, now: DateTime<Utc>) -> bool {
        let g = self.inner.lock().unwrap();
        if g.closed {
            return true;
        }
        if self.mcp {
            return now >= g.expires_at;
        }
        let Some(started) = g.started_at else {
            return now >= g.expires_at;
        };
        let idle = now - g.last_activity;
        let dur = now - started;
        idle > ChronoDuration::seconds(REMOTE_IDLE_TIMEOUT.as_secs() as i64)
            || dur > ChronoDuration::seconds(REMOTE_MAX_DURATION.as_secs() as i64)
    }

    fn attach_browser(&self, ticket: &str, ws: WebSocket, now: DateTime<Utc>) -> Result<String, WebSocket> {
        let mut g = self.inner.lock().unwrap();
        let valid = !g.closed
            && !g.browser_attached
            && now < g.expires_at
            && tickets_equal(&g.browser_ticket, ticket);
        if valid {
            g.browser_ticket.clear();
            g.browser_attached = true;
            g.pending_browser_ws = Some(ws);
            g.last_activity = now;
            Ok(g.agent_ticket.clone())
        } else {
            Err(ws)
        }
    }

    fn can_attach_agent(&self, client_uuid: &str, ticket: &str, now: DateTime<Utc>) -> bool {
        let g = self.inner.lock().unwrap();
        !g.closed
            && self.uuid == client_uuid
            && (g.browser_attached || self.mcp)
            && !g.agent_attached
            && now < g.expires_at
            && tickets_equal(&g.agent_ticket, ticket)
    }

    fn attach_agent(
        &self,
        client_uuid: &str,
        ticket: &str,
        now: DateTime<Utc>,
    ) -> Option<(Option<WebSocket>, watch::Receiver<bool>, DateTime<Utc>)> {
        let mut g = self.inner.lock().unwrap();
        let valid = !g.closed
            && self.uuid == client_uuid
            && (g.browser_attached || self.mcp)
            && !g.agent_attached
            && now < g.expires_at
            && tickets_equal(&g.agent_ticket, ticket);
        if !valid {
            return None;
        }
        g.agent_ticket.clear();
        g.agent_attached = true;
        g.started_at = Some(now);
        g.last_activity = now;
        let browser_ws = g.pending_browser_ws.take();
        let close_rx = g.close_tx.subscribe();
        Some((browser_ws, close_rx, g.expires_at))
    }

    fn record_hop_traffic(&self, browser_hop: bool, now: DateTime<Utc>) {
        let mut g = self.inner.lock().unwrap();
        if g.closed {
            return;
        }
        g.last_activity = now;
        if browser_hop {
            g.last_browser_traffic = Some(now);
        } else {
            g.last_agent_traffic = Some(now);
        }
    }

    fn hop_has_recent_traffic(&self, browser_hop: bool, now: DateTime<Utc>) -> bool {
        let g = self.inner.lock().unwrap();
        let last = if browser_hop {
            g.last_browser_traffic
        } else {
            g.last_agent_traffic
        };
        match last {
            Some(ts) => (now - ts) < ChronoDuration::seconds(REMOTE_PING_INTERVAL.as_secs() as i64),
            None => false,
        }
    }

    fn append_mcp_output(&self, data: &[u8]) {
        let mut g = self.inner.lock().unwrap();
        g.mcp_out.extend_from_slice(data);
        if g.mcp_out.len() > MCP_TERMINAL_OUTPUT_LIMIT {
            let drop_n = g.mcp_out.len() - MCP_TERMINAL_OUTPUT_LIMIT;
            g.mcp_out.drain(..drop_n);
            g.mcp_base += drop_n;
        }
        g.last_activity = Utc::now();
    }
}

pub struct RemoteSessionManager {
    db: Arc<DbCore>,
    config: Arc<ConfigStore>,
    accounts: Arc<AccountService>,
    clients: Arc<ClientService>,
    metrics: Arc<MetricStoreService>,
    agent_hub: Arc<AgentHub>,
    sessions: RwLock<HashMap<String, Arc<RemoteSession>>>,
    mcp_validator: RwLock<Option<McpLeaseValidator>>,
}

impl RemoteSessionManager {
    pub fn new(
        db: Arc<DbCore>,
        config: Arc<ConfigStore>,
        accounts: Arc<AccountService>,
        clients: Arc<ClientService>,
        metrics: Arc<MetricStoreService>,
        agent_hub: Arc<AgentHub>,
    ) -> Self {
        Self {
            db,
            config,
            accounts,
            clients,
            metrics,
            agent_hub,
            sessions: RwLock::new(HashMap::new()),
            mcp_validator: RwLock::new(None),
        }
    }

    pub fn set_mcp_lease_validator(&self, validator: McpLeaseValidator) {
        *self.mcp_validator.write().unwrap() = Some(validator);
    }

    fn mcp_authorization_valid(&self, session: &RemoteSession) -> bool {
        let validator = self.mcp_validator.read().unwrap().clone();
        if let Some(v) = validator {
            v(&session.lease_id, &session.user_uuid, &session.uuid)
        } else {
            self.accounts
                .session_still_valid(&session.user_uuid, &session.login_session)
        }
    }

    fn peek_admission(&self, login_session: &str, uuid: &str) -> Result<(), &'static str> {
        if self.metrics.entity_writes_blocked(uuid) {
            return Err("client is being deleted");
        }
        let hashed = session_lookup_key(login_session);
        let now = Utc::now();
        let (live, login_count) = {
            let map = self.sessions.read().unwrap();
            let mut live = 0usize;
            let mut login_count = 0usize;
            for s in map.values() {
                if s.stale(now) {
                    continue;
                }
                live += 1;
                if s.login_session == hashed {
                    login_count += 1;
                }
            }
            (live, login_count)
        };
        if live >= MAX_REMOTE_SESSIONS {
            return Err(ERR_REMOTE_SESSION_LIMIT);
        }
        if login_count >= MAX_REMOTE_SESSIONS_PER_LOGIN {
            return Err(ERR_LOGIN_SESSION_LIMIT);
        }
        Ok(())
    }

    fn put_session(&self, session: Arc<RemoteSession>) -> Result<(), &'static str> {
        let now = Utc::now();
        let (pruned, result) = {
            let mut map = self.sessions.write().unwrap();
            let mut pruned = Vec::new();
            let stale_ids: Vec<String> = map
                .iter()
                .filter(|(_, s)| s.stale(now))
                .map(|(id, _)| id.clone())
                .collect();
            for id in stale_ids {
                if let Some(s) = map.remove(&id) {
                    pruned.push(s);
                }
            }
            let blocked = self.metrics.entity_writes_blocked(&session.uuid);
            let login_count = if blocked {
                0
            } else {
                map.values()
                    .filter(|s| s.login_session == session.login_session)
                    .count()
            };
            let res = if blocked {
                Err("client is being deleted")
            } else if map.len() >= MAX_REMOTE_SESSIONS {
                Err(ERR_REMOTE_SESSION_LIMIT)
            } else if login_count >= MAX_REMOTE_SESSIONS_PER_LOGIN {
                Err(ERR_LOGIN_SESSION_LIMIT)
            } else {
                map.insert(session.id.clone(), session);
                Ok(())
            };
            (pruned, res)
        };
        self.close_taken_sessions(&pruned);
        result
    }

    fn put_session_under_delivery_gate(
        &self,
        session: Arc<RemoteSession>,
    ) -> Result<(), &'static str> {
        let mut put_res: Result<(), &'static str> = Ok(());
        let accepted = self.agent_hub.guard_remote_delivery(
            || remote_management_enabled(&self.config),
            || {
                if session.mcp && !self.mcp_authorization_valid(&session) {
                    put_res = Err(ERR_MCP_TERMINAL_UNAUTHORIZED);
                    return;
                }
                put_res = self.put_session(session);
            },
        );
        if !accepted {
            return Err(ERR_REMOTE_MANAGEMENT_DISABLED);
        }
        put_res
    }

    fn get_session(&self, id: &str) -> Option<Arc<RemoteSession>> {
        self.sessions.read().unwrap().get(id).cloned()
    }

    pub fn delete_session(&self, id: &str) {
        let removed = self.sessions.write().unwrap().remove(id);
        if let Some(s) = removed {
            self.close_taken_sessions(&[s]);
        }
    }

    fn close_taken_sessions(&self, taken: &[Arc<RemoteSession>]) {
        for s in taken {
            self.agent_hub.remove_v2_remote_request(&s.uuid, &s.id);
            let pending_ws = {
                let mut g = s.inner.lock().unwrap();
                if g.closed {
                    continue;
                }
                g.closed = true;
                g.mcp_closed = true;
                g.mcp_agent_tx.take();
                let _ = g.close_tx.send(true);
                g.pending_browser_ws.take()
            };
            drop(pending_ws);
        }
    }

    pub fn delete_owned_session(&self, id: &str, user_uuid: &str, login_session: &str) -> bool {
        let Some(session) = self.get_session(id) else {
            return true;
        };
        let owned = {
            let g = session.inner.lock().unwrap();
            !g.closed
                && session.user_uuid == user_uuid
                && session.login_session == session_lookup_key(login_session)
        };
        if !owned {
            return false;
        }
        self.delete_session(id);
        true
    }

    pub fn close_client_sessions(&self, uuid: &str) {
        self.close_matching(|s| s.uuid == uuid);
    }

    pub fn close_login_sessions(&self, login_session: &str) {
        if login_session.is_empty() {
            return;
        }
        let hashed = session_lookup_key(login_session);
        self.close_matching(|s| s.login_session == hashed);
    }

    pub fn close_user_sessions(&self, user_uuid: &str) {
        if user_uuid.is_empty() {
            return;
        }
        self.close_matching(|s| s.user_uuid == user_uuid);
    }

    pub fn close_all_sessions(&self) {
        self.close_matching(|_| true);
    }

    pub fn close_mcp_lease_sessions(&self, lease_id: &str) {
        if lease_id.is_empty() {
            return;
        }
        self.close_matching(|s| s.mcp && s.lease_id == lease_id);
    }

    pub fn count_mcp_lease_sessions(&self, lease_id: &str) -> usize {
        if lease_id.is_empty() {
            return 0;
        }
        let now = Utc::now();
        self.sessions
            .read()
            .unwrap()
            .values()
            .filter(|s| s.mcp && s.lease_id == lease_id && !s.stale(now))
            .count()
    }

    fn close_matching(&self, predicate: impl Fn(&RemoteSession) -> bool) {
        let ids: Vec<String> = self
            .sessions
            .read()
            .unwrap()
            .iter()
            .filter(|(_, s)| predicate(s))
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            self.delete_session(&id);
        }
    }

    fn dispatch_remote_request(
        &self,
        uuid: &str,
        params: &v2::RemoteRequestParams,
    ) -> Result<(), &'static str> {
        let mut dispatch_res: Result<(), &'static str> = Ok(());
        let accepted = self.agent_hub.guard_remote_delivery(
            || remote_management_enabled(&self.config),
            || {
                dispatch_res = self.enqueue_or_send_remote_request(uuid, params);
            },
        );
        if !accepted {
            return Err(ERR_REMOTE_MANAGEMENT_DISABLED);
        }
        dispatch_res
    }

    fn enqueue_or_send_remote_request(
        &self,
        uuid: &str,
        params: &v2::RemoteRequestParams,
    ) -> Result<(), &'static str> {
        let params_val = serde_json::to_value(params).unwrap_or(Value::Null);
        if let Some(conn) = self.agent_hub.get_connected_client(uuid) {
            let payload = v2::Request {
                jsonrpc: v2::VERSION.to_string(),
                method: v2::METHOD_AGENT_REMOTE.to_string(),
                params: Some(params_val.clone()),
                id: None,
            };
            if conn.send_json(&payload).is_ok() {
                return Ok(());
            }
        }
        if !self.agent_hub.is_present(uuid) {
            return Err(ERR_REMOTE_CLIENT_OFFLINE);
        }
        let blocked = self.metrics.entity_writes_blocked(uuid);
        if self
            .agent_hub
            .enqueue_v2_event(uuid, v2::METHOD_AGENT_REMOTE, params_val, blocked)
            .is_none()
        {
            return Err(ERR_REMOTE_QUEUE_FULL);
        }
        Ok(())
    }

    // ---- MCP Terminal API ----

    #[allow(clippy::too_many_arguments)]
    pub fn start_mcp_terminal(
        &self,
        uuid: &str,
        user_uuid: &str,
        login_session: &str,
        lease_id: &str,
        deadline: DateTime<Utc>,
        cols: i32,
        rows: i32,
    ) -> Result<String, String> {
        if !remote_management_enabled(&self.config) {
            return Err(ERR_REMOTE_MANAGEMENT_DISABLED.to_string());
        }
        if !self.agent_hub.is_present(uuid) {
            return Err(ERR_REMOTE_CLIENT_OFFLINE.to_string());
        }
        let now = Utc::now();
        if deadline <= now {
            return Err("MCP authorization has expired".to_string());
        }
        let sid = random::generate_random_string(32);
        let agent_ticket = random::generate_random_string(32);
        if sid.is_empty() || agent_ticket.is_empty() {
            return Err("failed to create MCP terminal".to_string());
        }
        let session = Arc::new(RemoteSession::new_mcp(
            sid.clone(),
            uuid.to_string(),
            user_uuid.to_string(),
            login_session.to_string(),
            lease_id.to_string(),
            agent_ticket.clone(),
            now,
            deadline,
        ));
        self.put_session_under_delivery_gate(Arc::clone(&session))
            .map_err(str::to_string)?;
        let req = v2::RemoteRequestParams {
            request_id: sid.clone(),
            ticket: agent_ticket,
        };
        if let Err(err) = self.dispatch_remote_request(uuid, &req) {
            self.delete_session(&sid);
            return Err(err.to_string());
        }
        if cols > 0 && rows > 0 {
            let _ = self.resize_mcp_terminal(&sid, cols, rows);
        }
        Ok(sid)
    }

    pub fn ensure_mcp_terminal(&self, session_id: &str, lease_id: &str) -> Result<(), String> {
        let Some(session) = self.get_session(session_id) else {
            return Err("terminal not found".to_string());
        };
        if !session.mcp || session.lease_id != lease_id {
            return Err("terminal not found".to_string());
        }
        let inactive = {
            let g = session.inner.lock().unwrap();
            Utc::now() >= g.expires_at
        };
        if inactive {
            return Err("terminal has expired".to_string());
        }
        if !self.mcp_authorization_valid(&session) {
            self.delete_session(&session.id);
            return Err(ERR_MCP_TERMINAL_UNAUTHORIZED.to_string());
        }
        Ok(())
    }

    pub fn mcp_terminal_agent_uuid(
        &self,
        session_id: &str,
        lease_id: &str,
    ) -> Result<String, String> {
        self.ensure_mcp_terminal(session_id, lease_id)?;
        let Some(session) = self.get_session(session_id) else {
            return Err("terminal not found".to_string());
        };
        Ok(session.uuid.clone())
    }

    pub fn mcp_terminal_ready(&self, session_id: &str) -> bool {
        let Some(session) = self.get_session(session_id) else {
            return false;
        };
        if !session.mcp {
            return false;
        }
        if !self.mcp_authorization_valid(&session) {
            self.delete_session(&session.id);
            return false;
        }
        let g = session.inner.lock().unwrap();
        g.agent_attached && g.mcp_agent_tx.is_some() && !g.closed
    }

    pub fn write_mcp_terminal(&self, session_id: &str, data: Vec<u8>) -> Result<(), String> {
        let Some(session) = self.get_session(session_id) else {
            return Err("terminal not found".to_string());
        };
        if !session.mcp {
            return Err("terminal not found".to_string());
        }
        if !self.mcp_authorization_valid(&session) {
            self.delete_session(&session.id);
            return Err(ERR_MCP_TERMINAL_UNAUTHORIZED.to_string());
        }
        let tx = {
            let g = session.inner.lock().unwrap();
            g.mcp_agent_tx.clone()
        };
        let Some(tx) = tx else {
            return Err("terminal is not ready".to_string());
        };
        session.record_hop_traffic(false, Utc::now());
        tx.send(Message::Binary(data.into()))
            .map_err(|_| "terminal is closed".to_string())
    }

    pub fn resize_mcp_terminal(
        &self,
        session_id: &str,
        cols: i32,
        rows: i32,
    ) -> Result<(), String> {
        let Some(session) = self.get_session(session_id) else {
            return Err("terminal not found".to_string());
        };
        if !session.mcp {
            return Err("terminal not found".to_string());
        }
        if !self.mcp_authorization_valid(&session) {
            self.delete_session(&session.id);
            return Err(ERR_MCP_TERMINAL_UNAUTHORIZED.to_string());
        }
        let tx = {
            let g = session.inner.lock().unwrap();
            g.mcp_agent_tx.clone()
        };
        let Some(tx) = tx else {
            return Ok(());
        };
        let payload = json!({"type": "resize", "cols": cols, "rows": rows}).to_string();
        tx.send(Message::Text(payload.into()))
            .map_err(|_| "terminal is closed".to_string())
    }

    pub fn read_mcp_terminal(
        &self,
        session_id: &str,
        cursor: i64,
        max_bytes: i64,
    ) -> (Vec<u8>, usize, bool) {
        let cur = cursor.max(0) as usize;
        let Some(session) = self.get_session(session_id) else {
            return (Vec::new(), cur, true);
        };
        if session.mcp && !self.mcp_authorization_valid(&session) {
            self.delete_session(&session.id);
            return (Vec::new(), cur, true);
        }
        let g = session.inner.lock().unwrap();
        let eff_cur = cur.max(g.mcp_base);
        let limit = if max_bytes <= 0 {
            64 << 10
        } else {
            (max_bytes as usize).min(256 << 10)
        };
        let offset = eff_cur.saturating_sub(g.mcp_base).min(g.mcp_out.len());
        let end = (offset + limit).min(g.mcp_out.len());
        let chunk = g.mcp_out[offset..end].to_vec();
        (chunk, g.mcp_base + end, g.mcp_closed || g.closed)
    }

    pub fn close_mcp_terminal(&self, session_id: &str) {
        self.delete_session(session_id);
    }
}

fn tickets_equal(left: &str, right: &str) -> bool {
    if left.is_empty() || left.len() != right.len() {
        return false;
    }
    bool::from(left.as_bytes().ct_eq(right.as_bytes()))
}

fn no_store_private(mut resp: Response) -> Response {
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, private"),
    );
    resp
}

fn check_remote_origin(
    method: &Method,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
) -> Result<(), Response> {
    if security::remote_origin_allowed(method, headers, peer) {
        Ok(())
    } else {
        Err(no_store_private(respond_error(
            StatusCode::FORBIDDEN,
            ERR_REMOTE_ORIGIN_DENIED,
        )))
    }
}

fn grant_error_response(err: RemoteCtlError) -> Response {
    let status = match err {
        RemoteCtlError::RateLimited | RemoteCtlError::PasswordBusy => {
            StatusCode::TOO_MANY_REQUESTS
        }
        RemoteCtlError::ApiKeyForbidden | RemoteCtlError::SsoReauth => StatusCode::FORBIDDEN,
        _ => StatusCode::UNAUTHORIZED,
    };
    no_store_private(respond_error(status, &err.to_string()))
}

fn rotated_grant_data(next_grant: &str, grant_expires: Option<DateTime<Utc>>) -> Option<Value> {
    if next_grant.is_empty() {
        return None;
    }
    Some(json!({
        "next_grant": next_grant,
        "grant_expires": grant_expires.unwrap_or_else(Utc::now),
    }))
}

fn create_session_admission_error(
    err: &str,
    next_grant: &str,
    grant_expires: Option<DateTime<Utc>>,
) -> Response {
    let (status, message) = if err == ERR_REMOTE_MANAGEMENT_DISABLED {
        (remote_policy_status(err), err)
    } else if err == ERR_REMOTE_SESSION_LIMIT || err == ERR_LOGIN_SESSION_LIMIT {
        (
            StatusCode::TOO_MANY_REQUESTS,
            "远程会话数量已满，请关闭不用的终端后重试",
        )
    } else {
        (StatusCode::CONFLICT, err)
    };
    no_store_private(respond(
        status,
        "error",
        message,
        rotated_grant_data(next_grant, grant_expires),
    ))
}

#[derive(Deserialize, Default)]
struct AuthorizeBody {
    #[serde(default)]
    password: String,
    #[serde(default)]
    otp: String,
    #[serde(default, rename = "2fa_code")]
    two_fa: String,
    #[serde(default)]
    ceremony_id: String,
    #[serde(default)]
    credential: Value,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    page_id: String,
}

pub async fn authorize(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let headers = req.headers().clone();
    if let Err(resp) = check_remote_origin(req.method(), &headers, peer) {
        return resp;
    }
    if auth.is_api_key() {
        return no_store_private(respond_error(
            StatusCode::FORBIDDEN,
            &RemoteCtlError::ApiKeyForbidden.to_string(),
        ));
    }
    if auth.principal.kind != PrincipalType::User {
        return no_store_private(respond_error(
            StatusCode::FORBIDDEN,
            "Remote control requires an administrator session",
        ));
    }
    let Some(login_session) = get_cookie(&headers, "session_token").filter(|s| !s.is_empty()) else {
        return no_store_private(respond_error(
            StatusCode::FORBIDDEN,
            "Remote control requires an administrator session",
        ));
    };

    let body_bytes = to_bytes(req.into_body(), 1 << 20).await.unwrap_or_default();
    let parsed: AuthorizeBody = serde_json::from_slice(&body_bytes).unwrap_or_default();
    let otp = if !parsed.otp.is_empty() {
        parsed.otp.as_str()
    } else {
        parsed.two_fa.as_str()
    };
    let scope = if parsed.scope.is_empty() {
        SCOPE_REMOTE
    } else {
        parsed.scope.as_str()
    };

    let confirmed_epoch = state.accounts.user_security_epoch(auth.user_uuid());
    let reauth_res = if !parsed.credential.is_null() || !parsed.ceremony_id.is_empty() {
        state.remotectl.reauthorize_passkey(
            auth.user_uuid(),
            &auth.remote_ip,
            || {
                state.passkey.finish_user_assertion(
                    &state.db,
                    &state.accounts,
                    &state.config,
                    &headers,
                    peer,
                    auth.user_uuid(),
                    &parsed.ceremony_id,
                    &parsed.credential,
                )
            },
        )
    } else {
        state
            .remotectl
            .reauthorize(auth.user_uuid(), &parsed.password, otp, &auth.remote_ip)
    };
    if let Err(err) = reauth_res {
        return grant_error_response(err);
    }

    match state.remotectl.issue_grant_at_epoch(
        auth.user_uuid(),
        &login_session,
        scope,
        &parsed.page_id,
        confirmed_epoch,
    ) {
        Ok((grant, expires)) => no_store_private(respond_success(json!({
            "grant": grant,
            "expires_at": expires,
            "scope": scope,
        }))),
        Err(err) => grant_error_response(err),
    }
}

#[derive(Deserialize)]
struct CreateSessionBody {
    uuid: String,
    #[serde(default)]
    grant: String,
    #[serde(default)]
    page_id: String,
}

pub async fn create_session(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let headers = req.headers().clone();
    if let Err(resp) = check_remote_origin(req.method(), &headers, peer) {
        return resp;
    }
    if auth.principal.kind != PrincipalType::User {
        return no_store_private(respond_error(
            StatusCode::FORBIDDEN,
            "Remote control requires an administrator session",
        ));
    }
    let Some(login_session) = get_cookie(&headers, "session_token").filter(|s| !s.is_empty()) else {
        return no_store_private(respond_error(
            StatusCode::FORBIDDEN,
            "Remote control requires an administrator session",
        ));
    };

    let body_bytes = to_bytes(req.into_body(), 1 << 20).await.unwrap_or_default();
    let parsed = match serde_json::from_slice::<CreateSessionBody>(&body_bytes) {
        Ok(b) if !b.uuid.is_empty() => b,
        _ => {
            return no_store_private(respond_error(
                StatusCode::BAD_REQUEST,
                "Client UUID is required",
            ));
        }
    };
    if parsed.grant.is_empty() {
        return grant_error_response(RemoteCtlError::GrantRequired);
    }

    let client = match state.clients.get_client_by_uuid(&parsed.uuid) {
        Ok(Some(c)) => c,
        _ => {
            return no_store_private(respond_error(StatusCode::NOT_FOUND, "Client not found"));
        }
    };
    if !state.agent_hub.is_present(&parsed.uuid) {
        return no_store_private(respond_error(
            StatusCode::CONFLICT,
            ERR_REMOTE_CLIENT_OFFLINE,
        ));
    }
    if let Err(err) = ensure_remote_allowed(&state.config, &client) {
        return no_store_private(respond_error(remote_policy_status(err), err));
    }
    if let Err(err) = state
        .remote_sessions
        .peek_admission(&login_session, &parsed.uuid)
    {
        return create_session_admission_error(err, "", None);
    }

    let (next_grant, grant_expires) = match state.remotectl.consume_and_rotate_grant(
        &parsed.grant,
        auth.user_uuid(),
        &login_session,
        SCOPE_REMOTE,
        &parsed.page_id,
    ) {
        Ok(pair) => pair,
        Err(err) => return grant_error_response(err),
    };

    let now = Utc::now();
    let sid = random::generate_random_string(32);
    let browser_ticket = random::generate_random_string(32);
    let agent_ticket = random::generate_random_string(32);
    if sid.is_empty() || browser_ticket.is_empty() || agent_ticket.is_empty() {
        return no_store_private(respond(
            StatusCode::INTERNAL_SERVER_ERROR,
            "error",
            "Failed to create secure remote session",
            rotated_grant_data(&next_grant, Some(grant_expires)),
        ));
    }
    let session = Arc::new(RemoteSession::new_browser(
        sid.clone(),
        parsed.uuid.clone(),
        auth.user_uuid().to_string(),
        login_session,
        auth.remote_ip.clone(),
        browser_ticket.clone(),
        agent_ticket,
        now,
    ));
    let expires_at = session.inner.lock().unwrap().expires_at;
    if let Err(err) = state
        .remote_sessions
        .put_session_under_delivery_gate(Arc::clone(&session))
    {
        return create_session_admission_error(err, &next_grant, Some(grant_expires));
    }

    let client_name = state.clients.display_name(&parsed.uuid);
    auditlog::event_pairs(
        &state.db,
        &auth.remote_ip,
        auth.user_uuid(),
        "terminal",
        "audit.remote_request",
        &[("name", &client_name)],
    );

    // Expire pending session if agent never attaches within pendingSessionTTL
    let mgr = Arc::clone(&state.remote_sessions);
    let sid_exp = sid.clone();
    let sess_weak = Arc::downgrade(&session);
    tokio::spawn(async move {
        tokio::time::sleep(PENDING_SESSION_TTL).await;
        if let Some(s) = sess_weak.upgrade() {
            let pending = s.inner.lock().unwrap().started_at.is_none();
            if pending {
                mgr.delete_session(&sid_exp);
            }
        }
    });

    no_store_private(respond_success(json!({
        "session_id": sid,
        "browser_ticket": browser_ticket,
        "expires_at": expires_at,
        "next_grant": next_grant,
        "grant_expires": grant_expires,
    })))
}

#[derive(Deserialize)]
struct CancelSessionBody {
    session_id: String,
}

pub async fn cancel_session(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let headers = req.headers().clone();
    if let Err(resp) = check_remote_origin(req.method(), &headers, peer) {
        return resp;
    }
    if auth.principal.kind != PrincipalType::User {
        return no_store_private(respond_error(
            StatusCode::FORBIDDEN,
            "Remote control requires an administrator session",
        ));
    }
    let body_bytes = to_bytes(req.into_body(), 1 << 20).await.unwrap_or_default();
    let parsed = match serde_json::from_slice::<CancelSessionBody>(&body_bytes) {
        Ok(b) if !b.session_id.is_empty() => b,
        _ => {
            return no_store_private(respond_error(
                StatusCode::BAD_REQUEST,
                "Remote session ID is required",
            ));
        }
    };
    let login_session = get_cookie(&headers, "session_token").unwrap_or_default();
    if login_session.is_empty()
        || !state.remote_sessions.delete_owned_session(
            &parsed.session_id,
            auth.user_uuid(),
            &login_session,
        )
    {
        return no_store_private(respond_error(
            StatusCode::NOT_FOUND,
            "Remote session not found",
        ));
    }
    no_store_private(respond_success(json!({ "released": true })))
}

#[derive(Deserialize, Default)]
struct RevokeGrantBody {
    #[serde(default)]
    grant: String,
}

pub async fn revoke_grant(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let headers = req.headers().clone();
    if let Err(resp) = check_remote_origin(req.method(), &headers, peer) {
        return resp;
    }
    if auth.principal.kind != PrincipalType::User {
        return no_store_private(respond_error(
            StatusCode::FORBIDDEN,
            "Remote control requires an administrator session",
        ));
    }
    let body_bytes = to_bytes(req.into_body(), 1 << 20).await.unwrap_or_default();
    let parsed: RevokeGrantBody = serde_json::from_slice(&body_bytes).unwrap_or_default();
    state.remotectl.revoke_grant(&parsed.grant);
    no_store_private(respond_success(json!({ "revoked": true })))
}

#[derive(Deserialize)]
struct BrowserAuthMsg {
    #[serde(default, rename = "type")]
    msg_type: String,
    #[serde(default)]
    session_id: String,
    #[serde(default)]
    ticket: String,
}

pub async fn connect_browser(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    extensions: axum::http::Extensions,
    method: Method,
    headers: HeaderMap,
    ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Response {
    let peer = extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    if !security::remote_origin_allowed(&method, &headers, peer) {
        return respond_error(StatusCode::FORBIDDEN, ERR_REMOTE_ORIGIN_DENIED);
    }
    let login_session = get_cookie(&headers, "session_token").unwrap_or_default();
    if auth.principal.kind != PrincipalType::User || login_session.is_empty() {
        return respond_error(StatusCode::NOT_FOUND, "Remote session not found");
    }
    let Ok(upgrade) = ws else {
        return respond_error(StatusCode::BAD_REQUEST, "Require WebSocket upgrade");
    };
    let user_uuid = auth.user_uuid().to_string();
    upgrade
        .max_message_size(REMOTE_READ_LIMIT)
        .max_frame_size(REMOTE_READ_LIMIT)
        .on_upgrade(move |socket| {
            handle_browser_ws(socket, state, user_uuid, login_session)
        })
}

async fn handle_browser_ws(
    mut socket: WebSocket,
    state: Arc<AppState>,
    user_uuid: String,
    login_session: String,
) {
    let first = tokio::time::timeout(Duration::from_secs(5), socket.recv()).await;
    let raw_text = match first {
        Ok(Some(Ok(Message::Text(t)))) => t.to_string(),
        Ok(Some(Ok(Message::Binary(b)))) => String::from_utf8_lossy(&b).into_owned(),
        _ => {
            let _ = socket.close().await;
            return;
        }
    };
    let auth_msg = match serde_json::from_str::<BrowserAuthMsg>(&raw_text) {
        Ok(m) if m.msg_type == "auth" && !m.session_id.is_empty() && !m.ticket.is_empty() => m,
        _ => {
            let _ = socket.close().await;
            return;
        }
    };

    let now = Utc::now();
    let Some(session) = state.remote_sessions.get_session(&auth_msg.session_id) else {
        let _ = socket
            .send(Message::Text(
                json!({"type": "remote.error", "message": "Remote session authorization failed"})
                    .to_string()
                    .into(),
            ))
            .await;
        let _ = socket.close().await;
        return;
    };
    let expires_at = session.inner.lock().unwrap().expires_at;
    if session.user_uuid != user_uuid
        || session.login_session != session_lookup_key(&login_session)
        || now > expires_at
    {
        let _ = socket
            .send(Message::Text(
                json!({"type": "remote.error", "message": "Remote session authorization failed"})
                    .to_string()
                    .into(),
            ))
            .await;
        let _ = socket.close().await;
        return;
    }

    // Send waiting status before storing the socket so attach_browser owns it cleanly.
    // Validate ticket first by attempting attach_browser; if accepted, wait for agent.
    let waiting_msg = json!({"type": "remote.status", "status": "waiting"}).to_string();
    let pre_valid = {
        let g = session.inner.lock().unwrap();
        !g.closed
            && !g.browser_attached
            && now < g.expires_at
            && tickets_equal(&g.browser_ticket, &auth_msg.ticket)
    };
    if !pre_valid {
        let _ = socket
            .send(Message::Text(
                json!({"type": "remote.error", "message": "Remote session authorization failed"})
                    .to_string()
                    .into(),
            ))
            .await;
        let _ = socket.close().await;
        return;
    }
    let _ = socket.send(Message::Text(waiting_msg.into())).await;

    let agent_ticket = match session.attach_browser(&auth_msg.ticket, socket, Utc::now()) {
        Ok(t) => t,
        Err(mut sock) => {
            let _ = sock
                .send(Message::Text(
                    json!({"type": "remote.error", "message": "Remote session authorization failed"})
                        .to_string()
                        .into(),
                ))
                .await;
            let _ = sock.close().await;
            return;
        }
    };

    let req = v2::RemoteRequestParams {
        request_id: session.id.clone(),
        ticket: agent_ticket,
    };
    if let Err(err) = state
        .remote_sessions
        .dispatch_remote_request(&session.uuid, &req)
    {
        let maybe_ws = session.inner.lock().unwrap().pending_browser_ws.take();
        if let Some(mut sock) = maybe_ws {
            let _ = sock
                .send(Message::Text(
                    json!({"type": "remote.error", "message": err})
                        .to_string()
                        .into(),
                ))
                .await;
            let _ = sock.close().await;
        }
        state.remote_sessions.delete_session(&session.id);
    }
}

pub async fn establish_agent(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    headers: HeaderMap,
    ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Response {
    let session_id = headers
        .get(LITE_REMOTE_SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_string();
    let ticket = headers
        .get(LITE_REMOTE_TICKET_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_string();

    let Some(session) = state.remote_sessions.get_session(&session_id) else {
        return respond_error(StatusCode::NOT_FOUND, "Remote session not found");
    };
    let expires_at = session.inner.lock().unwrap().expires_at;
    let now = Utc::now();
    if auth.principal.kind != PrincipalType::Agent
        || auth.principal.client_uuid != session.uuid
        || now > expires_at
    {
        return respond_error(StatusCode::NOT_FOUND, "Remote session not found");
    }
    if !session.can_attach_agent(&auth.principal.client_uuid, &ticket, now) {
        return respond_error(StatusCode::UNAUTHORIZED, "Remote session authorization failed");
    }
    // AllowAgentWebSocket: reject non-empty Origin
    if headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(|s| !s.is_empty())
        .unwrap_or(false)
    {
        return respond_error(StatusCode::FORBIDDEN, "WebSocket origin not allowed");
    }
    let Ok(upgrade) = ws else {
        state.remote_sessions.delete_session(&session.id);
        return respond_error(StatusCode::BAD_REQUEST, "Require WebSocket upgrade");
    };

    let client_uuid = auth.principal.client_uuid.clone();
    let mgr = Arc::clone(&state.remote_sessions);
    upgrade
        .max_message_size(REMOTE_READ_LIMIT)
        .max_frame_size(REMOTE_READ_LIMIT)
        .on_upgrade(move |agent_ws| async move {
            let Some((browser_ws, close_rx, expires)) =
                session.attach_agent(&client_uuid, &ticket, Utc::now())
            else {
                let mut s = agent_ws;
                let _ = s.close().await;
                return;
            };
            if !session.forward_started.swap(true, Ordering::AcqRel) {
                if session.mcp {
                    forward_mcp_session(mgr, session, agent_ws, close_rx, expires).await;
                } else if let Some(b_ws) = browser_ws {
                    forward_browser_session(mgr, session, b_ws, agent_ws, close_rx).await;
                } else {
                    let mut s = agent_ws;
                    let _ = s.close().await;
                    mgr.delete_session(&session.id);
                }
            }
        })
}

async fn forward_browser_session(
    mgr: Arc<RemoteSessionManager>,
    session: Arc<RemoteSession>,
    browser_ws: WebSocket,
    agent_ws: WebSocket,
    mut close_rx: watch::Receiver<bool>,
) {
    let started_at = session
        .inner
        .lock()
        .unwrap()
        .started_at
        .unwrap_or_else(Utc::now);
    let client_name = mgr.clients.display_name(&session.uuid);
    auditlog::event_pairs(
        &mgr.db,
        &session.requester_ip,
        &session.user_uuid,
        "terminal",
        "audit.remote_open",
        &[("name", &client_name)],
    );

    let (mut b_sink, mut b_stream) = browser_ws.split();
    let (mut a_sink, mut a_stream) = agent_ws.split();

    let (b_tx, mut b_rx) = mpsc::unbounded_channel::<Message>();
    let (a_tx, mut a_rx) = mpsc::unbounded_channel::<Message>();
    let (err_tx, mut err_rx) = mpsc::channel::<()>(4);

    let b_writer_err = err_tx.clone();
    let b_writer = tokio::spawn(async move {
        while let Some(msg) = b_rx.recv().await {
            if b_sink.send(msg).await.is_err() {
                let _ = b_writer_err.try_send(());
                break;
            }
        }
        let _ = b_sink.send(Message::Close(None)).await;
    });

    let a_writer_err = err_tx.clone();
    let a_writer = tokio::spawn(async move {
        while let Some(msg) = a_rx.recv().await {
            if a_sink.send(msg).await.is_err() {
                let _ = a_writer_err.try_send(());
                break;
            }
        }
        let _ = a_sink.send(Message::Close(None)).await;
    });

    // Browser -> Agent reader
    let s_ba = Arc::clone(&session);
    let mgr_ba = Arc::clone(&mgr);
    let a_tx_ba = a_tx.clone();
    let err_ba = err_tx.clone();
    let ba_reader = tokio::spawn(async move {
        loop {
            let next = tokio::time::timeout(REMOTE_IDLE_TIMEOUT, b_stream.next()).await;
            let msg = match next {
                Ok(Some(Ok(m))) => m,
                _ => {
                    let _ = err_ba.try_send(());
                    break;
                }
            };
            let now = Utc::now();
            s_ba.record_hop_traffic(true, now);
            match msg {
                Message::Text(txt) => {
                    if is_remote_heartbeat(txt.as_bytes()) {
                        continue;
                    }
                    if let Some(op) = file_operation_audit(txt.as_bytes()) {
                        let name = mgr_ba.clients.display_name(&s_ba.uuid);
                        auditlog::event_pairs(
                            &mgr_ba.db,
                            &s_ba.requester_ip,
                            &s_ba.user_uuid,
                            "warn",
                            "audit.remote_file",
                            &[("name", &name), ("operation", op)],
                        );
                    }
                    if a_tx_ba.send(Message::Text(txt)).is_err() {
                        let _ = err_ba.try_send(());
                        break;
                    }
                    s_ba.record_hop_traffic(false, now);
                }
                Message::Binary(bin) => {
                    if let Some(op) = file_operation_audit(&bin) {
                        let name = mgr_ba.clients.display_name(&s_ba.uuid);
                        auditlog::event_pairs(
                            &mgr_ba.db,
                            &s_ba.requester_ip,
                            &s_ba.user_uuid,
                            "warn",
                            "audit.remote_file",
                            &[("name", &name), ("operation", op)],
                        );
                    }
                    if a_tx_ba.send(Message::Binary(bin)).is_err() {
                        let _ = err_ba.try_send(());
                        break;
                    }
                    s_ba.record_hop_traffic(false, now);
                }
                Message::Ping(_) | Message::Pong(_) => {}
                Message::Close(_) => {
                    let _ = err_ba.try_send(());
                    break;
                }
            }
        }
    });

    // Agent -> Browser reader
    let s_ab = Arc::clone(&session);
    let b_tx_ab = b_tx.clone();
    let err_ab = err_tx.clone();
    let ab_reader = tokio::spawn(async move {
        loop {
            let next = tokio::time::timeout(REMOTE_IDLE_TIMEOUT, a_stream.next()).await;
            let msg = match next {
                Ok(Some(Ok(m))) => m,
                _ => {
                    let _ = err_ab.try_send(());
                    break;
                }
            };
            let now = Utc::now();
            s_ab.record_hop_traffic(false, now);
            match msg {
                Message::Text(txt) => {
                    if b_tx_ab.send(Message::Text(txt)).is_err() {
                        let _ = err_ab.try_send(());
                        break;
                    }
                    s_ab.record_hop_traffic(true, now);
                }
                Message::Binary(bin) => {
                    if b_tx_ab.send(Message::Binary(bin)).is_err() {
                        let _ = err_ab.try_send(());
                        break;
                    }
                    s_ab.record_hop_traffic(true, now);
                }
                Message::Ping(_) | Message::Pong(_) => {}
                Message::Close(_) => {
                    let _ = err_ab.try_send(());
                    break;
                }
            }
        }
    });

    let max_timer = tokio::time::sleep(REMOTE_MAX_DURATION);
    tokio::pin!(max_timer);
    let mut ping_tick = tokio::time::interval(REMOTE_PING_INTERVAL);
    ping_tick.tick().await;

    loop {
        tokio::select! {
            _ = err_rx.recv() => break,
            _ = &mut max_timer => break,
            _ = close_rx.changed() => {
                if *close_rx.borrow() {
                    break;
                }
            }
            _ = ping_tick.tick() => {
                if !mgr.accounts.session_still_valid(&session.user_uuid, &session.login_session) {
                    break;
                }
                let now = Utc::now();
                if !session.hop_has_recent_traffic(true, now) {
                    let _ = b_tx.send(Message::Ping(Vec::new().into()));
                }
                if !session.hop_has_recent_traffic(false, now) {
                    let _ = a_tx.send(Message::Ping(Vec::new().into()));
                }
            }
        }
    }

    ba_reader.abort();
    ab_reader.abort();
    drop(b_tx);
    drop(a_tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), b_writer).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), a_writer).await;

    mgr.delete_session(&session.id);
    let dur_str = format_go_duration(Utc::now() - started_at);
    let name_end = mgr.clients.display_name(&session.uuid);
    auditlog::event_pairs(
        &mgr.db,
        &session.requester_ip,
        &session.user_uuid,
        "terminal",
        "audit.remote_close",
        &[("name", &name_end), ("duration", &dur_str)],
    );
}

async fn forward_mcp_session(
    mgr: Arc<RemoteSessionManager>,
    session: Arc<RemoteSession>,
    agent_ws: WebSocket,
    mut close_rx: watch::Receiver<bool>,
    limit: DateTime<Utc>,
) {
    let started_at = session
        .inner
        .lock()
        .unwrap()
        .started_at
        .unwrap_or_else(Utc::now);
    let client_name = mgr.clients.display_name(&session.uuid);
    auditlog::event_pairs(
        &mgr.db,
        &session.requester_ip,
        &session.user_uuid,
        "terminal",
        "audit.mcp_terminal_open",
        &[("name", &client_name)],
    );

    let (mut a_sink, mut a_stream) = agent_ws.split();
    let (a_tx, mut a_rx) = mpsc::unbounded_channel::<Message>();
    let already_closed = {
        let mut g = session.inner.lock().unwrap();
        if g.closed {
            true
        } else {
            g.mcp_agent_tx = Some(a_tx.clone());
            false
        }
    };
    if already_closed {
        let _ = a_sink.send(Message::Close(None)).await;
        return;
    }

    let (err_tx, mut err_rx) = mpsc::channel::<()>(2);
    let writer_err = err_tx.clone();
    let writer = tokio::spawn(async move {
        while let Some(msg) = a_rx.recv().await {
            if a_sink.send(msg).await.is_err() {
                let _ = writer_err.try_send(());
                break;
            }
        }
        let _ = a_sink.send(Message::Close(None)).await;
    });

    let s_rd = Arc::clone(&session);
    let reader_err = err_tx.clone();
    let reader = tokio::spawn(async move {
        loop {
            let now = Utc::now();
            let remain = (limit - now)
                .to_std()
                .unwrap_or(Duration::ZERO);
            if remain.is_zero() {
                let _ = reader_err.try_send(());
                break;
            }
            let next = tokio::time::timeout(remain, a_stream.next()).await;
            let msg = match next {
                Ok(Some(Ok(m))) => m,
                _ => {
                    let _ = reader_err.try_send(());
                    break;
                }
            };
            s_rd.record_hop_traffic(false, Utc::now());
            match msg {
                Message::Binary(bin) => s_rd.append_mcp_output(&bin),
                Message::Text(txt) => s_rd.append_mcp_output(txt.as_bytes()),
                Message::Ping(_) | Message::Pong(_) => {}
                Message::Close(_) => {
                    let _ = reader_err.try_send(());
                    break;
                }
            }
        }
    });

    let remain = (limit - Utc::now()).to_std().unwrap_or(Duration::ZERO);
    let limit_sleep = tokio::time::sleep(remain);
    tokio::pin!(limit_sleep);
    let mut ping_tick = tokio::time::interval(REMOTE_PING_INTERVAL);
    ping_tick.tick().await;

    loop {
        tokio::select! {
            _ = err_rx.recv() => break,
            _ = &mut limit_sleep => break,
            _ = close_rx.changed() => {
                if *close_rx.borrow() {
                    break;
                }
            }
            _ = ping_tick.tick() => {
                let now = Utc::now();
                let inactive = now >= session.inner.lock().unwrap().expires_at;
                if inactive || !mgr.mcp_authorization_valid(&session) {
                    break;
                }
                if !session.hop_has_recent_traffic(false, now) {
                    let _ = a_tx.send(Message::Ping(Vec::new().into()));
                }
            }
        }
    }

    reader.abort();
    {
        let mut g = session.inner.lock().unwrap();
        g.mcp_closed = true;
        g.mcp_agent_tx.take();
    }
    drop(a_tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), writer).await;
    mgr.delete_session(&session.id);

    let dur_str = format_go_duration(Utc::now() - started_at);
    let name_end = mgr.clients.display_name(&session.uuid);
    auditlog::event_pairs(
        &mgr.db,
        &session.requester_ip,
        &session.user_uuid,
        "terminal",
        "audit.mcp_terminal_close",
        &[("name", &name_end), ("duration", &dur_str)],
    );
}

fn is_remote_heartbeat(data: &[u8]) -> bool {
    serde_json::from_slice::<Value>(data)
        .ok()
        .and_then(|v| v.get("type").and_then(Value::as_str).map(|t| t == "heartbeat"))
        .unwrap_or(false)
}

fn file_operation_audit(data: &[u8]) -> Option<&'static str> {
    let val: Value = serde_json::from_slice(data).ok()?;
    match val.get("type").and_then(Value::as_str)? {
        "file.create" => Some("file.create"),
        "file.mkdir" => Some("file.mkdir"),
        "file.copy" => Some("file.copy"),
        "file.delete" => Some("file.delete"),
        "file.rename" => Some("file.rename"),
        "file.upload.start" => Some("file.upload.start"),
        _ => None,
    }
}

fn format_go_duration(d: ChronoDuration) -> String {
    let ms = d.num_milliseconds().max(0);
    if ms < 1000 {
        return format!("{ms}ms");
    }
    let secs = (ms as f64) / 1000.0;
    format!("{secs:.3}s")
}
