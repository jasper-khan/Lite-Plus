use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde_json::Value;
use tokio::sync::{mpsc, watch};

use crate::protocol::v2;
use crate::utils::random;

const RECENT_REPORT_RETENTION_SECS: i64 = 60;
const DEFAULT_PRESENCE_TTL: Duration = Duration::from_secs(20);
pub const POST_PRESENCE_TTL: Duration = Duration::from_secs(35);
const V2_EVENT_QUEUE_LIMIT: usize = 128;
const V2_EVENT_TTL_SECS: i64 = 5 * 60;
const V2_PING_EVENT_TTL_SECS: i64 = 3;
const V2_ROUTE_EVENT_TTL_SECS: i64 = 2 * 60;
const V2_REMOTE_EVENT_TTL_SECS: i64 = 45;

pub struct AgentConn {
    pub id: i64,
    tx: mpsc::UnboundedSender<String>,
    close_tx: watch::Sender<bool>,
}

impl AgentConn {
    pub fn new(id: i64) -> (Arc<Self>, mpsc::UnboundedReceiver<String>, watch::Receiver<bool>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let (close_tx, close_rx) = watch::channel(false);
        (Arc::new(Self { id, tx, close_tx }), rx, close_rx)
    }

    pub fn send_json<T: serde::Serialize>(&self, value: &T) -> Result<(), String> {
        let text = serde_json::to_string(value).map_err(|e| e.to_string())?;
        self.tx.send(text).map_err(|_| "agent connection closed".to_string())
    }

    pub fn close(&self) {
        let _ = self.close_tx.send(true);
    }
}

struct PresenceEntry {
    id: i64,
    expire: Instant,
}

struct PostPresenceState {
    conn_id: i64,
    generation: u64,
    timer: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for PostPresenceState {
    fn drop(&mut self) {
        if let Some(handle) = self.timer.take() {
            handle.abort();
        }
    }
}

struct V2EventQueue {
    events: Vec<v2::Event>,
    // Monotonic watch generation subscribed under the queue mutex prevents missed wakeups.
    signal_tx: tokio::sync::watch::Sender<u64>,
}

impl V2EventQueue {
    fn new() -> Self {
        let (signal_tx, _) = tokio::sync::watch::channel(0u64);
        Self {
            events: Vec::new(),
            signal_tx,
        }
    }

    fn wake(&self) {
        self.signal_tx.send_modify(|g| *g = g.wrapping_add(1));
    }
}

pub struct PresenceHooks {
    pub on_online: Arc<dyn Fn(&str, i64) + Send + Sync>,
    pub on_rebind: Arc<dyn Fn(&str, i64, i64) + Send + Sync>,
    pub on_offline: Arc<dyn Fn(&str, i64) + Send + Sync>,
}

#[derive(Debug, Clone)]
pub struct RemovedV2Event {
    pub uuid: String,
    pub event: v2::Event,
}

pub type ExpiredExecHandler = Arc<dyn Fn(&str, &str) + Send + Sync>;

pub struct AgentHub {
    next_id: AtomicI64,
    connected: RwLock<HashMap<String, Arc<AgentConn>>>,
    presence_only: RwLock<HashMap<String, PresenceEntry>>,
    post_presence: Mutex<HashMap<String, PostPresenceState>>,
    latest_reports: RwLock<HashMap<String, v2::Report>>,
    recent_reports: Mutex<HashMap<String, Vec<v2::Report>>>,
    event_queues: Mutex<HashMap<String, V2EventQueue>>,
    presence_hooks: RwLock<Option<PresenceHooks>>,
    remote_delivery_mu: Mutex<()>,
    expired_v2_exec_handler: RwLock<Option<ExpiredExecHandler>>,
}

impl Default for AgentHub {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentHub {
    pub fn new() -> Self {
        Self {
            next_id: AtomicI64::new(1),
            connected: RwLock::new(HashMap::new()),
            presence_only: RwLock::new(HashMap::new()),
            post_presence: Mutex::new(HashMap::new()),
            latest_reports: RwLock::new(HashMap::new()),
            recent_reports: Mutex::new(HashMap::new()),
            event_queues: Mutex::new(HashMap::new()),
            presence_hooks: RwLock::new(None),
            remote_delivery_mu: Mutex::new(()),
            expired_v2_exec_handler: RwLock::new(None),
        }
    }

    pub fn set_presence_hooks(&self, hooks: PresenceHooks) {
        *self.presence_hooks.write().unwrap() = Some(hooks);
    }

    pub fn set_expired_v2_exec_handler(&self, handler: ExpiredExecHandler) {
        *self.expired_v2_exec_handler.write().unwrap() = Some(handler);
    }

    /// Serializes remote-management / MCP enqueue against turning the site switch off.
    pub fn guard_remote_delivery<F: FnOnce()>(
        &self,
        allowed: impl FnOnce() -> bool,
        f: F,
    ) -> bool {
        let _guard = self.remote_delivery_mu.lock().unwrap();
        if !allowed() {
            return false;
        }
        f();
        true
    }

    pub fn drain_remote_delivery<T>(&self, f: impl FnOnce() -> T) -> T {
        let _guard = self.remote_delivery_mu.lock().unwrap();
        f()
    }

    pub fn next_conn_id(&self) -> i64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn get_connected_client(&self, uuid: &str) -> Option<Arc<AgentConn>> {
        self.connected.read().unwrap().get(uuid).cloned()
    }

    pub fn set_connected_client(&self, uuid: &str, conn: Arc<AgentConn>, blocked: bool) -> bool {
        if blocked {
            conn.close();
            return false;
        }
        let old = self
            .connected
            .write()
            .unwrap()
            .insert(uuid.to_string(), conn);
        if let Some(prev) = old {
            prev.close();
        }
        true
    }

    pub fn delete_client_conditionally(&self, uuid: &str, conn_id: i64) {
        let mut g = self.connected.write().unwrap();
        if let Some(cur) = g.get(uuid) {
            if cur.id == conn_id {
                g.remove(uuid);
            }
        }
    }

    pub fn delete_connected_client(&self, uuid: &str) {
        let old = self.connected.write().unwrap().remove(uuid);
        self.presence_only.write().unwrap().remove(uuid);
        self.post_presence.lock().unwrap().remove(uuid);
        self.latest_reports.write().unwrap().remove(uuid);
        self.recent_reports.lock().unwrap().remove(uuid);
        if let Some(conn) = old {
            conn.close();
        }
        self.remove_v2_event_queue(uuid);
    }

    pub fn active_connection_id(&self, uuid: &str) -> Option<i64> {
        if let Some(c) = self.connected.read().unwrap().get(uuid) {
            return Some(c.id);
        }
        if let Some(p) = self.presence_only.read().unwrap().get(uuid) {
            if p.expire > Instant::now() {
                return Some(p.id);
            }
        }
        None
    }

    pub fn is_present(&self, uuid: &str) -> bool {
        self.active_connection_id(uuid).is_some()
    }

    pub fn keep_alive_presence(&self, uuid: &str, conn_id: i64, ttl: Duration, blocked: bool) {
        if blocked {
            return;
        }
        self.presence_only.write().unwrap().insert(
            uuid.to_string(),
            PresenceEntry {
                id: conn_id,
                expire: Instant::now() + ttl,
            },
        );
    }

    pub fn set_presence(&self, uuid: &str, conn_id: i64, present: bool, blocked: bool) {
        if present && blocked {
            return;
        }
        let mut g = self.presence_only.write().unwrap();
        if present {
            g.insert(
                uuid.to_string(),
                PresenceEntry {
                    id: conn_id,
                    expire: Instant::now() + DEFAULT_PRESENCE_TTL,
                },
            );
            return;
        }
        if let Some(cur) = g.get(uuid) {
            if cur.id == conn_id {
                g.remove(uuid);
            }
        }
    }

    pub fn refresh_post_presence(self: &Arc<Self>, uuid: &str, blocked: bool) {
        if blocked {
            return;
        }
        let (conn_id, gen, is_new) = {
            let mut g = self.post_presence.lock().unwrap();
            if let Some(entry) = g.get_mut(uuid) {
                if let Some(prev) = entry.timer.take() {
                    prev.abort();
                }
                entry.generation = entry.generation.wrapping_add(1);
                (entry.conn_id, entry.generation, false)
            } else {
                let id = self.next_conn_id();
                g.insert(
                    uuid.to_string(),
                    PostPresenceState {
                        conn_id: id,
                        generation: 0,
                        timer: None,
                    },
                );
                (id, 0, true)
            }
        };
        self.keep_alive_presence(uuid, conn_id, POST_PRESENCE_TTL, false);
        if is_new {
            if let Some(ref hooks) = *self.presence_hooks.read().unwrap() {
                (hooks.on_online)(uuid, conn_id);
            }
        }

        let hub = Arc::clone(self);
        let uuid_owned = uuid.to_string();
        let handle = tokio::spawn(async move {
            tokio::time::sleep(POST_PRESENCE_TTL).await;
            let expired = {
                let mut g = hub.post_presence.lock().unwrap();
                match g.get(&uuid_owned) {
                    Some(st) if st.conn_id == conn_id && st.generation == gen => {
                        if let Some(mut removed) = g.remove(&uuid_owned) {
                            // Clear handle before drop so the expired task never aborts itself.
                            removed.timer = None;
                        }
                        true
                    }
                    _ => false,
                }
            };
            if expired {
                hub.set_presence(&uuid_owned, conn_id, false, false);
                let live_id = hub.active_connection_id(&uuid_owned);
                let hooks_opt = hub.presence_hooks.read().unwrap();
                if let Some(ref hooks) = *hooks_opt {
                    if let Some(live) = live_id {
                        (hooks.on_rebind)(&uuid_owned, conn_id, live);
                    } else {
                        (hooks.on_offline)(&uuid_owned, conn_id);
                    }
                }
            }
        });
        {
            let mut g = self.post_presence.lock().unwrap();
            if let Some(entry) = g.get_mut(uuid) {
                if entry.conn_id == conn_id && entry.generation == gen {
                    entry.timer = Some(handle);
                } else {
                    handle.abort();
                }
            } else {
                handle.abort();
            }
        }
    }

    pub fn clear_post_presence(&self, uuid: &str) {
        let removed = self.post_presence.lock().unwrap().remove(uuid);
        if let Some(st) = removed {
            let conn_id = st.conn_id;
            drop(st);
            self.set_presence(uuid, conn_id, false, false);
        }
    }

    pub fn get_all_online_uuids(&self) -> Vec<String> {
        let mut set: HashSet<String> = HashSet::new();
        for k in self.connected.read().unwrap().keys() {
            set.insert(k.clone());
        }
        let now = Instant::now();
        for (k, v) in self.presence_only.read().unwrap().iter() {
            if v.expire > now {
                set.insert(k.clone());
            }
        }
        let mut out: Vec<String> = set.into_iter().collect();
        out.sort();
        out
    }

    // ---- Reports ----

    pub fn record_report(&self, mut report: v2::Report, blocked: bool) {
        if report.uuid.is_empty() || blocked {
            return;
        }
        if report.updated_at.timestamp() == 0 && report.updated_at.timestamp_subsec_nanos() == 0 {
            report.updated_at = Utc::now();
        } else {
            report.updated_at = report.updated_at.with_timezone(&Utc);
        }
        {
            let mut latest = self.latest_reports.write().unwrap();
            let should_update = latest
                .get(&report.uuid)
                .map_or(true, |cur| report.updated_at >= cur.updated_at);
            if should_update {
                latest.insert(report.uuid.clone(), report.clone());
            }
        }
        let cutoff = Utc::now() - ChronoDuration::seconds(RECENT_REPORT_RETENTION_SECS);
        let mut recent = self.recent_reports.lock().unwrap();
        let list = recent.entry(report.uuid.clone()).or_default();
        list.retain(|r| r.updated_at >= cutoff);
        if report.updated_at < cutoff {
            if list.is_empty() {
                recent.remove(&report.uuid);
            }
            return;
        }
        let pos = list.partition_point(|r| r.updated_at <= report.updated_at);
        list.insert(pos, report);
    }

    pub fn get_latest_reports(&self) -> HashMap<String, v2::Report> {
        self.latest_reports.read().unwrap().clone()
    }

    pub fn get_recent_reports(&self, uuid: &str) -> Vec<v2::Report> {
        let cutoff = Utc::now() - ChronoDuration::seconds(RECENT_REPORT_RETENTION_SECS);
        let mut recent = self.recent_reports.lock().unwrap();
        let Some(list) = recent.get_mut(uuid) else {
            return Vec::new();
        };
        list.retain(|r| r.updated_at >= cutoff);
        if list.is_empty() {
            recent.remove(uuid);
            return Vec::new();
        }
        list.clone()
    }

    pub fn delete_latest_report(&self, uuid: &str) {
        self.latest_reports.write().unwrap().remove(uuid);
        self.recent_reports.lock().unwrap().remove(uuid);
    }

    // ---- V2 Event Queue ----

    pub fn enqueue_v2_event(
        &self,
        uuid: &str,
        method: &str,
        params: Value,
        blocked: bool,
    ) -> Option<v2::Event> {
        if blocked || uuid.is_empty() {
            return None;
        }
        let now = Utc::now();
        let ttl = event_ttl_duration(method, &params, now);
        let event = v2::Event {
            id: hex::encode(random::random_bytes(8)),
            method: method.to_string(),
            params: Some(params),
            created_at: now,
            expires_at: now + ttl,
            handed_off: false,
        };
        let (pushed, expired) = {
            let mut queues = self.event_queues.lock().unwrap();
            let q = queues
                .entry(uuid.to_string())
                .or_insert_with(V2EventQueue::new);
            let expired = prune_expired_locked(q, now);
            coalesce_event_locked(q, &event);
            if q.events.len() >= V2_EVENT_QUEUE_LIMIT {
                (false, expired)
            } else {
                q.events.push(event.clone());
                q.wake();
                (true, expired)
            }
        };
        self.handle_expired_v2_events(uuid, &expired);
        pushed.then_some(event)
    }

    pub fn dispatch_v2_event(&self, uuid: &str, method: &str, params: Value, blocked: bool) -> bool {
        if let Some(conn) = self.get_connected_client(uuid) {
            let payload = v2::Request {
                jsonrpc: v2::VERSION.to_string(),
                method: method.to_string(),
                params: Some(params.clone()),
                id: None,
            };
            if conn.send_json(&payload).is_ok() {
                return true;
            }
        }
        self.enqueue_v2_event(uuid, method, params, blocked)
            .is_some()
    }

    pub fn dispatch_v2_exec_event(
        &self,
        uuid: &str,
        params: &v2::ExecParams,
        blocked: bool,
    ) -> (bool, bool) {
        let params_val = serde_json::to_value(params).unwrap_or(Value::Null);
        let Some(event) =
            self.enqueue_v2_event(uuid, v2::METHOD_AGENT_EXEC, params_val, blocked)
        else {
            return (false, false);
        };
        if let Some(conn) = self.get_connected_client(uuid) {
            let payload = v2::Request {
                jsonrpc: v2::VERSION.to_string(),
                method: event.method.clone(),
                params: event.params.clone(),
                id: Some(Value::String(event.id.clone())),
            };
            if conn.send_json(&payload).is_ok() {
                self.mark_v2_event_handed_off(uuid, &event.id);
                return (true, true);
            }
        }
        (true, false)
    }

    pub fn mark_v2_event_handed_off(&self, uuid: &str, event_id: &str) {
        if uuid.is_empty() || event_id.is_empty() {
            return;
        }
        let mut queues = self.event_queues.lock().unwrap();
        if let Some(q) = queues.get_mut(uuid) {
            if let Some(ev) = q.events.iter_mut().find(|e| e.id == event_id) {
                ev.handed_off = true;
            }
        }
    }

    pub fn dispatch_v2_config(
        &self,
        uuid: &str,
        params: &v2::ConfigParams,
        blocked: bool,
    ) -> (Option<v2::Event>, bool, bool) {
        let params_val = serde_json::to_value(params).unwrap_or(Value::Null);
        let Some(event) =
            self.enqueue_v2_event(uuid, v2::METHOD_AGENT_CONFIG, params_val, blocked)
        else {
            return (None, false, true);
        };
        if let Some(conn) = self.get_connected_client(uuid) {
            let payload = v2::Request {
                jsonrpc: v2::VERSION.to_string(),
                method: event.method.clone(),
                params: event.params.clone(),
                id: Some(Value::String(event.id.clone())),
            };
            if conn.send_json(&payload).is_ok() {
                return (Some(event), true, true);
            }
        }
        (Some(event), false, true)
    }

    pub fn take_v2_events(&self, uuid: &str, ack_ids: &[String], limit: usize) -> Vec<v2::Event> {
        let (events, expired) = {
            let mut queues = self.event_queues.lock().unwrap();
            let Some(q) = queues.get_mut(uuid) else {
                return Vec::new();
            };
            ack_events_locked(q, ack_ids);
            let expired = prune_expired_locked(q, Utc::now());
            let events = take_events_locked(q, limit);
            (events, expired)
        };
        self.handle_expired_v2_events(uuid, &expired);
        events
    }

    pub async fn wait_v2_events(
        &self,
        uuid: &str,
        ack_ids: &[String],
        timeout: Duration,
        blocked: bool,
    ) -> Vec<v2::Event> {
        if blocked {
            return Vec::new();
        }
        let (early, mut signal_rx, expired) = {
            let mut queues = self.event_queues.lock().unwrap();
            let q = queues
                .entry(uuid.to_string())
                .or_insert_with(V2EventQueue::new);
            ack_events_locked(q, ack_ids);
            let expired = prune_expired_locked(q, Utc::now());
            let events = take_events_locked(q, V2_EVENT_QUEUE_LIMIT);
            if !events.is_empty() || timeout.is_zero() {
                (Some(events), None, expired)
            } else {
                (None, Some(q.signal_tx.subscribe()), expired)
            }
        };
        self.handle_expired_v2_events(uuid, &expired);
        if let Some(events) = early {
            return events;
        }
        if let Some(rx) = signal_rx.as_mut() {
            let _ = tokio::time::timeout(timeout, rx.changed()).await;
        }
        self.take_v2_events(uuid, &[], V2_EVENT_QUEUE_LIMIT)
    }

    pub fn ack_v2_events(&self, uuid: &str, ack_ids: &[String]) {
        if ack_ids.is_empty() {
            return;
        }
        let mut queues = self.event_queues.lock().unwrap();
        if let Some(q) = queues.get_mut(uuid) {
            ack_events_locked(q, ack_ids);
        }
    }

    pub fn remove_v2_events_by_task_id(&self, uuid: &str, task_id: &str) {
        if uuid.is_empty() || task_id.is_empty() {
            return;
        }
        let mut queues = self.event_queues.lock().unwrap();
        if let Some(q) = queues.get_mut(uuid) {
            q.events.retain(|ev| {
                let id = match ev.method.as_str() {
                    v2::METHOD_AGENT_EXEC => exec_task_id(ev),
                    v2::METHOD_AGENT_MCP_EXEC | v2::METHOD_AGENT_MCP_FILE => mcp_task_id(ev),
                    _ => String::new(),
                };
                id != task_id
            });
        }
    }

    pub fn remove_mcp_work_events_by_lease_id(&self, lease_id: &str) -> Vec<RemovedV2Event> {
        if lease_id.is_empty() {
            return Vec::new();
        }
        let mut queues = self.event_queues.lock().unwrap();
        let mut removed = Vec::new();
        for (uuid, q) in queues.iter_mut() {
            let mut kept = Vec::with_capacity(q.events.len());
            for ev in q.events.drain(..) {
                if (ev.method == v2::METHOD_AGENT_MCP_EXEC
                    || ev.method == v2::METHOD_AGENT_MCP_FILE)
                    && mcp_event_lease_id(&ev) == lease_id
                {
                    removed.push(RemovedV2Event {
                        uuid: uuid.clone(),
                        event: ev,
                    });
                } else {
                    kept.push(ev);
                }
            }
            q.events = kept;
        }
        removed
    }

    pub fn remove_exec_events_by_task_ids(&self, task_ids: &[String]) -> Vec<RemovedV2Event> {
        let wanted: HashSet<&str> = task_ids
            .iter()
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .collect();
        if wanted.is_empty() {
            return Vec::new();
        }
        let mut queues = self.event_queues.lock().unwrap();
        let mut removed = Vec::new();
        for (uuid, q) in queues.iter_mut() {
            let mut kept = Vec::with_capacity(q.events.len());
            for ev in q.events.drain(..) {
                if ev.method == v2::METHOD_AGENT_EXEC && wanted.contains(exec_task_id(&ev).as_str())
                {
                    removed.push(RemovedV2Event {
                        uuid: uuid.clone(),
                        event: ev,
                    });
                } else {
                    kept.push(ev);
                }
            }
            q.events = kept;
        }
        removed
    }

    pub fn remove_all_v2_events_by_methods(&self, methods: &[&str]) -> Vec<RemovedV2Event> {
        if methods.is_empty() {
            return Vec::new();
        }
        let blocked: HashSet<&str> = methods.iter().copied().collect();
        let mut queues = self.event_queues.lock().unwrap();
        let mut removed = Vec::new();
        for (uuid, q) in queues.iter_mut() {
            let mut kept = Vec::with_capacity(q.events.len());
            for ev in q.events.drain(..) {
                if blocked.contains(ev.method.as_str()) {
                    removed.push(RemovedV2Event {
                        uuid: uuid.clone(),
                        event: ev,
                    });
                } else {
                    kept.push(ev);
                }
            }
            q.events = kept;
        }
        removed
    }

    pub fn remove_v2_remote_request(&self, uuid: &str, request_id: &str) {
        if uuid.is_empty() || request_id.is_empty() {
            return;
        }
        let mut queues = self.event_queues.lock().unwrap();
        if let Some(q) = queues.get_mut(uuid) {
            q.events.retain(|ev| {
                !(ev.method == v2::METHOD_AGENT_REMOTE
                    && v2_remote_request_id(ev) == request_id)
            });
        }
    }

    pub fn sweep_expired_v2_events(&self) {
        let now = Utc::now();
        let expired: Vec<(String, Vec<v2::Event>)> = {
            let mut queues = self.event_queues.lock().unwrap();
            let mut out = Vec::new();
            for (uuid, q) in queues.iter_mut() {
                let evs = prune_expired_locked(q, now);
                if !evs.is_empty() {
                    out.push((uuid.clone(), evs));
                }
            }
            out
        };
        for (uuid, evs) in expired {
            self.handle_expired_v2_events(&uuid, &evs);
        }
    }

    fn handle_expired_v2_events(&self, uuid: &str, events: &[v2::Event]) {
        if uuid.is_empty() || events.is_empty() {
            return;
        }
        let handler = self.expired_v2_exec_handler.read().unwrap().clone();
        let Some(handler) = handler else {
            return;
        };
        for ev in events {
            if ev.method != v2::METHOD_AGENT_EXEC
                && ev.method != v2::METHOD_AGENT_MCP_EXEC
                && ev.method != v2::METHOD_AGENT_MCP_FILE
            {
                continue;
            }
            if ev.method == v2::METHOD_AGENT_EXEC && ev.handed_off {
                continue;
            }
            let task_id = if ev.method == v2::METHOD_AGENT_EXEC {
                exec_task_id(ev)
            } else {
                mcp_task_id(ev)
            };
            if !task_id.is_empty() {
                handler(uuid, &task_id);
            }
        }
    }

    pub fn remove_v2_event_queue(&self, uuid: &str) {
        let removed = self.event_queues.lock().unwrap().remove(uuid);
        if let Some(q) = removed {
            q.wake();
        }
    }
}

pub fn exec_task_id(event: &v2::Event) -> String {
    event
        .params
        .as_ref()
        .and_then(|p| p.get("task_id").and_then(Value::as_str))
        .unwrap_or("")
        .to_string()
}

pub fn mcp_task_id(event: &v2::Event) -> String {
    let Some(p) = event.params.as_ref() else {
        return String::new();
    };
    if let Some(tid) = p.get("task_id").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        return tid.to_string();
    }
    p.get("operation_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

pub fn mcp_event_lease_id(event: &v2::Event) -> String {
    if event.method != v2::METHOD_AGENT_MCP_EXEC && event.method != v2::METHOD_AGENT_MCP_FILE {
        return String::new();
    }
    event
        .params
        .as_ref()
        .and_then(|p| p.get("lease_id").and_then(Value::as_str))
        .unwrap_or("")
        .to_string()
}

fn v2_remote_request_id(event: &v2::Event) -> String {
    event
        .params
        .as_ref()
        .and_then(|p| p.get("request_id").and_then(Value::as_str))
        .unwrap_or("")
        .to_string()
}

fn event_ttl_duration(method: &str, params: &Value, now: DateTime<Utc>) -> ChronoDuration {
    let mut ttl = ChronoDuration::seconds(V2_EVENT_TTL_SECS);
    match method {
        v2::METHOD_AGENT_PING => ttl = ChronoDuration::seconds(V2_PING_EVENT_TTL_SECS),
        v2::METHOD_AGENT_ROUTE => ttl = ChronoDuration::seconds(V2_ROUTE_EVENT_TTL_SECS),
        v2::METHOD_AGENT_REMOTE => ttl = ChronoDuration::seconds(V2_REMOTE_EVENT_TTL_SECS),
        v2::METHOD_AGENT_MCP_EXEC | v2::METHOD_AGENT_MCP_FILE => {
            if let Some(until) = mcp_params_deadline(params) {
                let mut remain = until - now;
                if remain < ChronoDuration::seconds(1) {
                    remain = ChronoDuration::seconds(1);
                }
                if remain < ttl {
                    ttl = remain;
                }
            }
        }
        _ => {}
    }
    ttl
}

fn mcp_params_deadline(params: &Value) -> Option<DateTime<Utc>> {
    let mut earliest: Option<DateTime<Utc>> = None;
    for key in ["operation_deadline", "expires_at", "execution_lease_deadline"] {
        let Some(raw) = params.get(key).and_then(Value::as_str) else {
            continue;
        };
        let Ok(dt) = DateTime::parse_from_rfc3339(raw) else {
            continue;
        };
        let utc = dt.with_timezone(&Utc);
        if utc.timestamp() == 0 && utc.timestamp_subsec_nanos() == 0 {
            continue;
        }
        if earliest.map_or(true, |cur| utc < cur) {
            earliest = Some(utc);
        }
    }
    earliest
}

fn coalesce_key(event: &v2::Event) -> Option<String> {
    match event.method.as_str() {
        v2::METHOD_AGENT_CONFIG
        | v2::METHOD_AGENT_FIREWALL_APPLY
        | v2::METHOD_AGENT_FIREWALL_SNAPSHOT
        | v2::METHOD_AGENT_FIREWALL_ADOPT
        | v2::METHOD_AGENT_FIREWALL_INSTALL
        | v2::METHOD_AGENT_PROTECTION_APPLY_CONFIG
        | v2::METHOD_AGENT_PROTECTION_PRECHECK
        | v2::METHOD_AGENT_PROTECTION_UPGRADE => Some(event.method.clone()),
        v2::METHOD_AGENT_PROTECTION_GROUP_SNAPSHOT => event
            .params
            .as_ref()
            .and_then(|p| p.get("snapshot"))
            .and_then(|s| s.get("group_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|g| !g.is_empty())
            .map(|g| format!("{}:{g}", event.method)),
        v2::METHOD_AGENT_ROUTE => event
            .params
            .as_ref()
            .and_then(|p| p.get("task_id"))
            .and_then(Value::as_u64)
            .filter(|&id| id != 0)
            .map(|id| format!("{}:{id}", event.method)),
        v2::METHOD_AGENT_PING => event
            .params
            .as_ref()
            .and_then(|p| p.get("ping_task_id"))
            .and_then(Value::as_u64)
            .filter(|&id| id != 0)
            .map(|id| format!("{}:{id}", event.method)),
        _ => None,
    }
}

fn coalesce_event_locked(q: &mut V2EventQueue, incoming: &v2::Event) {
    let Some(key) = coalesce_key(incoming) else {
        return;
    };
    q.events
        .retain(|existing| coalesce_key(existing).as_deref() != Some(key.as_str()));
}

fn ack_events_locked(q: &mut V2EventQueue, ack_ids: &[String]) {
    if ack_ids.is_empty() || q.events.is_empty() {
        return;
    }
    let set: HashSet<&str> = ack_ids.iter().map(String::as_str).collect();
    q.events.retain(|ev| !set.contains(ev.id.as_str()));
}

fn prune_expired_locked(q: &mut V2EventQueue, now: DateTime<Utc>) -> Vec<v2::Event> {
    if q.events.is_empty() {
        return Vec::new();
    }
    let mut kept = Vec::with_capacity(q.events.len());
    let mut expired = Vec::new();
    for ev in q.events.drain(..) {
        if ev.expires_at > now {
            kept.push(ev);
        } else {
            expired.push(ev);
        }
    }
    q.events = kept;
    expired
}

fn take_events_locked(q: &mut V2EventQueue, limit: usize) -> Vec<v2::Event> {
    let take = if limit == 0 || limit > q.events.len() {
        q.events.len()
    } else {
        limit
    };
    for ev in q.events.iter_mut().take(take) {
        ev.handed_off = true;
    }
    q.events[..take].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_delete_connected_client_aborts_post_presence_timer_via_drop() {
        let hub = Arc::new(AgentHub::new());
        hub.refresh_post_presence("client-drop", false);
        assert!(hub.is_present("client-drop"));

        // Verify the timer exists and is still pending, then remove via delete_connected_client.
        let aborted_check = {
            let mut g = hub.post_presence.lock().unwrap();
            let st = g.get_mut("client-drop").expect("post_presence entry");
            st.timer.as_ref().expect("timer handle").abort_handle()
        };
        assert!(!aborted_check.is_finished());

        hub.delete_connected_client("client-drop");
        assert!(!hub.is_present("client-drop"));

        // Yield once so Tokio completes cancellation of the aborted sleep task.
        tokio::task::yield_now().await;
        assert!(aborted_check.is_finished());
    }
}
