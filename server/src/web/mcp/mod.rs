pub mod admin;
pub mod nodemgt_tools;
pub mod oauth;
pub mod operations;
pub mod store;
pub mod tools;

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::{header, HeaderMap, Uri};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Duration as ChronoDuration, TimeZone, Utc};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use url::Url;

use crate::database::accounts::AccountService;
use crate::database::clients::ClientService;
use crate::database::config::{self, ConfigStore};
use crate::database::dbcore::DbCore;
use crate::database::metricstore::MetricStoreService;
use crate::database::models::McpLease;
use crate::nodemgt::control::NodeMgtControl;
use crate::nodemgt::ops::NodeMgtOps;
use crate::nodemgt::store::NodeMgtStore;
use crate::protocol::v2;
use crate::utils::{random, requestscheme};
use crate::web::agent::{AgentHub, RemovedV2Event};
use crate::web::remote::{remote_management_enabled, RemoteSessionManager};

pub const MIN_DURATION_MINUTES: i32 = 1;
pub const DEFAULT_MAX_DURATION_MINUTES: i32 = 24 * 60;
pub const HARD_MAX_DURATION_MINUTES: i32 = 72 * 60;
pub const DEFAULT_DURATION_MINUTES: i32 = 30;
pub const DEFAULT_MAX_CONCURRENCY: i32 = 4;
pub const MAX_CONCURRENCY_CAP: i32 = 16;
pub const ACCESS_TOKEN_TTL_SECS: i64 = 5 * 60;
pub const AUTH_CODE_TTL_SECS: i64 = 180;
pub const DEFAULT_EXEC_TIMEOUT_SECS: i64 = 5 * 60;
pub const MAX_OUTPUT_CACHE: usize = 1 << 20;
pub const ADMIN_OUTPUT_PREVIEW_MAX: usize = 800;
pub const DEFAULT_READ_BYTES: usize = 64 << 10;
pub const MAX_READ_BYTES: usize = 256 << 10;
pub const POLICY_VERSION: i32 = 1;
pub const MAX_ACTIVE_LEASES: usize = 32;
pub const MAX_ACTIVE_LEASES_PER_USER: usize = 8;

pub const EXECUTION_LEASE_WINDOW_SECS: i64 = 15;
pub const ADMIN_HISTORY_RETENTION_SECS: i64 = 3 * 24 * 3600;
pub const OPERATION_OUTPUT_RETENTION_SECS: i64 = 15 * 60;
pub const OUTPUT_COMPACT_MIN_INTERVAL_SECS: i64 = 60;

pub const TOKEN_PREFIX_ACCESS: &str = "mcp_";
pub const TOKEN_PREFIX_REFRESH: &str = "mcr_";
pub const TOKEN_PREFIX_CODE: &str = "mcc_";
pub const PKCE_S256: &str = "S256";
pub const SCOPE_AGENT_FULL: &str = "agent:full";
pub const MODE_FULL: &str = "full";

pub const STATUS_PENDING: &str = "pending";
pub const STATUS_ACTIVE: &str = "active";
pub const STATUS_REVOKED: &str = "revoked";
pub const STATUS_EXPIRED: &str = "expired";
pub const STATUS_DENIED: &str = "denied";

pub const KIND_ACCESS: &str = "access";
pub const KIND_REFRESH: &str = "refresh";
pub const KIND_CODE: &str = "code";

pub const OP_ACCEPTED: &str = "accepted";
pub const OP_RUNNING: &str = "running";
pub const OP_SUCCEEDED: &str = "succeeded";
pub const OP_FAILED: &str = "failed";
pub const OP_CANCEL_REQUESTED: &str = "cancel_requested";
pub const OP_CANCELLED: &str = "cancelled";
pub const OP_EXPIRED: &str = "expired";
pub const OP_UNKNOWN: &str = "unknown";

pub const REASON_RESTART: &str = "server_restart";
pub const REASON_REVOKED: &str = "revoked";
pub const REASON_USER_SECURITY: &str = "user_security";
pub const REASON_LOGIN_REVOKED: &str = "login_session";
pub const REASON_MCP_OFF: &str = "mcp_disabled";
pub const REASON_REMOTE_OFF: &str = "remote_disabled";
pub const REASON_REFRESH_REUSE: &str = "refresh_reuse";
pub const REASON_CODE_UNREDEEMED: &str = "code_unredeemed";

pub const ERR_DURATION_INVALID: &str =
    "authorization duration must be an integer between 1 and 4320 minutes";
pub const ERR_DURATION_OVER_MAX: &str = "authorization duration exceeds the site maximum";
pub const ERR_SETTINGS_INVALID: &str = "MCP duration settings are invalid";
pub const ERR_PKCE_INVALID: &str = "PKCE S256 is required";
pub const ERR_REDIRECT_INVALID: &str = "redirect URI is not allowed";
pub const ERR_TOKEN_REUSE: &str = "refresh token reuse detected";
pub const ERR_API_KEY_FORBIDDEN: &str = "API keys cannot authorize MCP";
pub const ERR_MCP_DISABLED: &str = "MCP is disabled";
pub const ERR_REMOTE_DISABLED: &str = "站点未启用远程管理";
pub const ERR_LEASE_INACTIVE: &str = "MCP authorization is no longer active";
pub const ERR_NODE_NOT_IN_LEASE: &str = "this node is not in the current MCP authorization";
pub const ERR_AGENT_UNSUPPORTED: &str = "当前 Agent 不支持 MCP 完整管理，请升级";
pub const ERR_CONCURRENCY: &str = "MCP concurrency budget is full";
pub const ERR_IDEMPOTENCY_CONFLICT: &str = "idempotency key was reused with different arguments";
pub const ERR_CODE_NOT_REDEEMABLE: &str = "authorization code is not redeemable";
pub const ERR_AUTHORIZATION_DENIED: &str = "authorization denied";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DurationSettings {
    pub default_minutes: i32,
    pub max_minutes: i32,
    pub max_concurrency: i32,
}

#[derive(Debug, Clone)]
pub(crate) struct TokenPair {
    pub access: String,
    pub refresh: String,
    pub expires_in: i64,
    pub scope: String,
    pub token_type: String,
    pub resource: String,
    #[allow(dead_code)]
    pub lease_id: String,
    pub err: Option<String>,
}

pub(crate) struct RefreshWait {
    pub done_tx: watch::Sender<bool>,
    pub pair: Mutex<Option<TokenPair>>,
}

#[derive(Debug, Clone)]
pub(crate) struct McpDownloadRef {
    #[allow(dead_code)]
    pub lease_id: String,
    pub agent_uuid: String,
    pub expires_at: DateTime<Utc>,
}

pub struct McpService {
    pub(crate) db: Arc<DbCore>,
    pub(crate) config: Arc<ConfigStore>,
    pub(crate) accounts: Arc<AccountService>,
    pub(crate) clients: Arc<ClientService>,
    pub(crate) metrics: Arc<MetricStoreService>,
    pub(crate) agent_hub: Arc<AgentHub>,
    pub(crate) remote_sessions: Arc<RemoteSessionManager>,
    pub(crate) nodemgt_store: Arc<NodeMgtStore>,
    pub(crate) nodemgt_control: Arc<NodeMgtControl>,
    pub(crate) nodemgt_ops: Arc<NodeMgtOps>,
    pub(crate) op_wait: Mutex<HashMap<String, watch::Sender<bool>>>,
    pub(crate) create_op_mu: Mutex<()>,
    pub(crate) refresh_in: Mutex<HashMap<String, Arc<RefreshWait>>>,
    pub(crate) register_hits: Mutex<HashMap<String, Vec<DateTime<Utc>>>>,
    pub(crate) authorize_mu: Mutex<()>,
    pub(crate) downloads: Mutex<HashMap<String, McpDownloadRef>>,
    pub(crate) last_output_compact: Mutex<Option<DateTime<Utc>>>,
}

impl McpService {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        db: Arc<DbCore>,
        config: Arc<ConfigStore>,
        accounts: Arc<AccountService>,
        clients: Arc<ClientService>,
        metrics: Arc<MetricStoreService>,
        agent_hub: Arc<AgentHub>,
        remote_sessions: Arc<RemoteSessionManager>,
        nodemgt_store: Arc<NodeMgtStore>,
        nodemgt_control: Arc<NodeMgtControl>,
        nodemgt_ops: Arc<NodeMgtOps>,
    ) -> Self {
        Self {
            db,
            config,
            accounts,
            clients,
            metrics,
            agent_hub,
            remote_sessions,
            nodemgt_store,
            nodemgt_control,
            nodemgt_ops,
            op_wait: Mutex::new(HashMap::new()),
            create_op_mu: Mutex::new(()),
            refresh_in: Mutex::new(HashMap::new()),
            register_hits: Mutex::new(HashMap::new()),
            authorize_mu: Mutex::new(()),
            downloads: Mutex::new(HashMap::new()),
            last_output_compact: Mutex::new(None),
        }
    }

    pub fn mcp_enabled(&self) -> bool {
        self.config.get_bool_no_write(config::ALLOW_MCP_KEY, false)
    }

    pub fn site_duration_settings(&self) -> DurationSettings {
        let def = self.config.get_i64_no_write(
            config::MCP_DEFAULT_DURATION_MIN_KEY,
            DEFAULT_DURATION_MINUTES as i64,
        ) as i32;
        let max = self.config.get_i64_no_write(
            config::MCP_MAX_DURATION_MIN_KEY,
            DEFAULT_MAX_DURATION_MINUTES as i64,
        ) as i32;
        let conc = self.config.get_i64_no_write(
            config::MCP_MAX_CONCURRENCY_KEY,
            DEFAULT_MAX_CONCURRENCY as i64,
        ) as i32;
        normalize_settings(def, max, conc).unwrap_or(DurationSettings {
            default_minutes: DEFAULT_DURATION_MINUTES,
            max_minutes: DEFAULT_MAX_DURATION_MINUTES,
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
        })
    }

    pub fn validate_terminal_lease(&self, lease_id: &str, user_uuid: &str, node_uuid: &str) -> bool {
        let Ok(lease) = self.load_live_lease(lease_id, Utc::now()) else {
            return false;
        };
        lease.owner_user_uuid == user_uuid && store::lease_contains_node(&lease, node_uuid)
    }

    pub fn spawn_renewal_loop(
        self: &Arc<Self>,
        mut stop_rx: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let svc = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(5));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Skip immediate tick so first renewal fires after 5s matching Go time.NewTicker
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        svc.renew_running_execution_leases();
                    }
                }
            }
        })
    }

    pub fn renew_running_execution_leases(&self) {
        if !self.mcp_enabled() || !remote_management_enabled(&self.config) {
            return;
        }
        let now = Utc::now();
        let Ok(ops) = self.list_running_operations() else {
            return;
        };
        let mut grouped: HashMap<(String, String), Vec<DateTime<Utc>>> = HashMap::new();
        for op in ops {
            grouped
                .entry((op.lease_id, op.agent_uuid))
                .or_default()
                .push(op.deadline);
        }
        for ((lease_id, agent_uuid), deadlines) in grouped {
            if !deadlines.iter().any(|d| *d > now) {
                continue;
            }
            let Ok(lease) = self.load_live_lease(&lease_id, now) else {
                continue;
            };
            if !store::lease_contains_node(&lease, &agent_uuid) {
                continue;
            }
            let Some(deadline) = min_time(&[
                lease.expires_at,
                now + ChronoDuration::seconds(EXECUTION_LEASE_WINDOW_SECS),
            ]) else {
                continue;
            };
            if deadline <= now {
                continue;
            }
            let params = v2::McpRenewParams {
                lease_id: lease.id,
                execution_lease_deadline: deadline,
            };
            let blocked = self.metrics.entity_writes_blocked(&agent_uuid);
            self.agent_hub.dispatch_v2_event(
                &agent_uuid,
                v2::METHOD_AGENT_MCP_RENEW,
                serde_json::to_value(params).unwrap_or(Value::Null),
                blocked,
            );
        }
    }

    pub(crate) fn mcp_dispatch_allowed(
        &self,
        lease_id: &str,
        uuid: &str,
        expires_at: DateTime<Utc>,
    ) -> bool {
        if !remote_management_enabled(&self.config) || !self.mcp_enabled() {
            return false;
        }
        let Ok(lease) = self.load_live_lease(lease_id, Utc::now()) else {
            return false;
        };
        mcp_dispatch_matches_lease(&lease, uuid, expires_at)
    }

    pub(crate) fn dispatch_mcp_exec(&self, uuid: &str, params: v2::McpExecParams) -> bool {
        let mut queued = false;
        let lease_id = params.lease_id.clone();
        let expires_at = params.expires_at;
        let params_val = serde_json::to_value(&params).unwrap_or(Value::Null);
        let accepted = self.agent_hub.guard_remote_delivery(
            || self.mcp_dispatch_allowed(&lease_id, uuid, expires_at),
            || {
                let blocked = self.metrics.entity_writes_blocked(uuid);
                if let Some(ev) = self.agent_hub.enqueue_v2_event(
                    uuid,
                    v2::METHOD_AGENT_MCP_EXEC,
                    params_val.clone(),
                    blocked,
                ) {
                    queued = !ev.id.is_empty();
                    if queued {
                        if let Some(conn) = self.agent_hub.get_connected_client(uuid) {
                            let payload = v2::Request {
                                jsonrpc: v2::VERSION.to_string(),
                                method: ev.method,
                                params: ev.params,
                                id: Some(Value::String(ev.id)),
                            };
                            let _ = conn.send_json(&payload);
                        }
                    }
                }
            },
        );
        accepted && queued
    }

    pub(crate) fn dispatch_mcp_file(&self, uuid: &str, params: v2::McpFileParams) -> bool {
        let mut queued = false;
        let lease_id = params.lease_id.clone();
        let expires_at = params.expires_at;
        let params_val = serde_json::to_value(&params).unwrap_or(Value::Null);
        let accepted = self.agent_hub.guard_remote_delivery(
            || self.mcp_dispatch_allowed(&lease_id, uuid, expires_at),
            || {
                let blocked = self.metrics.entity_writes_blocked(uuid);
                if let Some(ev) = self.agent_hub.enqueue_v2_event(
                    uuid,
                    v2::METHOD_AGENT_MCP_FILE,
                    params_val.clone(),
                    blocked,
                ) {
                    queued = !ev.id.is_empty();
                    if queued {
                        if let Some(conn) = self.agent_hub.get_connected_client(uuid) {
                            let payload = v2::Request {
                                jsonrpc: v2::VERSION.to_string(),
                                method: ev.method,
                                params: ev.params,
                                id: Some(Value::String(ev.id)),
                            };
                            let _ = conn.send_json(&payload);
                        }
                    }
                }
            },
        );
        accepted && queued
    }

    pub fn drain_mcp_delivery(&self) -> Vec<RemovedV2Event> {
        self.agent_hub.drain_remote_delivery(|| {
            let _ = self.revoke_all_active(REASON_MCP_OFF);
            self.agent_hub.remove_all_v2_events_by_methods(&mcp_methods())
        })
    }
}

pub fn mcp_methods() -> [&'static str; 5] {
    [
        v2::METHOD_AGENT_MCP_EXEC,
        v2::METHOD_AGENT_MCP_CANCEL,
        v2::METHOD_AGENT_MCP_RENEW,
        v2::METHOD_AGENT_MCP_REVOKE,
        v2::METHOD_AGENT_MCP_FILE,
    ]
}

pub(crate) fn mcp_dispatch_matches_lease(
    lease: &McpLease,
    uuid: &str,
    expires_at: DateTime<Utc>,
) -> bool {
    if expires_at == DateTime::UNIX_EPOCH || !store::lease_contains_node(lease, uuid) {
        return false;
    }
    expires_at <= lease.expires_at
}

pub fn normalize_settings(
    default_minutes: i32,
    max_minutes: i32,
    concurrency: i32,
) -> Result<DurationSettings, &'static str> {
    if !(MIN_DURATION_MINUTES..=HARD_MAX_DURATION_MINUTES).contains(&max_minutes) {
        return Err(ERR_SETTINGS_INVALID);
    }
    if !(MIN_DURATION_MINUTES..=max_minutes).contains(&default_minutes) {
        return Err(ERR_SETTINGS_INVALID);
    }
    if !(1..=MAX_CONCURRENCY_CAP).contains(&concurrency) {
        return Err(ERR_SETTINGS_INVALID);
    }
    Ok(DurationSettings {
        default_minutes,
        max_minutes,
        max_concurrency: concurrency,
    })
}

pub fn parse_duration_minutes(raw: Option<&Value>) -> Result<i32, &'static str> {
    let Some(val) = raw else {
        return Err(ERR_DURATION_INVALID);
    };
    match val {
        Value::Null => Err(ERR_DURATION_INVALID),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                normalize_duration_minutes(i)
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() || f.fract() != 0.0 {
                    return Err(ERR_DURATION_INVALID);
                }
                normalize_duration_minutes(f as i64)
            } else {
                Err(ERR_DURATION_INVALID)
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed.contains(['.', 'e', 'E']) {
                return Err(ERR_DURATION_INVALID);
            }
            let parsed = trimmed.parse::<i64>().map_err(|_| ERR_DURATION_INVALID)?;
            normalize_duration_minutes(parsed)
        }
        _ => Err(ERR_DURATION_INVALID),
    }
}

fn normalize_duration_minutes(value: i64) -> Result<i32, &'static str> {
    if value < MIN_DURATION_MINUTES as i64 || value > HARD_MAX_DURATION_MINUTES as i64 {
        return Err(ERR_DURATION_INVALID);
    }
    Ok(value as i32)
}

pub fn validate_lease_duration(minutes: i32, mut site_max: i32) -> Result<i32, String> {
    let normalized = normalize_duration_minutes(minutes as i64).map_err(str::to_string)?;
    if !(MIN_DURATION_MINUTES..=HARD_MAX_DURATION_MINUTES).contains(&site_max) {
        site_max = HARD_MAX_DURATION_MINUTES;
    }
    if normalized > site_max {
        return Err(format!("{ERR_DURATION_OVER_MAX} ({site_max})"));
    }
    Ok(normalized)
}

pub fn lease_expires_at(issued_at: DateTime<Utc>, minutes: i32) -> DateTime<Utc> {
    issued_at + ChronoDuration::minutes(minutes as i64)
}

pub fn truncate_ttl(
    now: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    ttl: ChronoDuration,
) -> ChronoDuration {
    if expires_at <= now {
        return ChronoDuration::zero();
    }
    let remain = expires_at - now;
    if remain < ttl {
        remain
    } else {
        ttl
    }
}

pub fn long_term_expires_at() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2100, 1, 1, 0, 0, 0).unwrap()
}

pub fn authorization_policy(
    requested: Option<bool>,
    now: DateTime<Utc>,
    minutes: i32,
) -> Result<(bool, DateTime<Utc>), &'static str> {
    let long_term = requested.unwrap_or(false);
    if long_term {
        let expires = long_term_expires_at();
        if expires <= now {
            return Err(ERR_LEASE_INACTIVE);
        }
        return Ok((true, expires));
    }
    Ok((false, lease_expires_at(now, minutes)))
}

pub fn new_opaque_token(prefix: &str) -> (String, String) {
    let raw = random::random_bytes(32);
    let plain = format!("{prefix}{}", hex::encode(raw));
    let hash = hash_token(&plain);
    (plain, hash)
}

pub fn new_id(prefix: &str) -> String {
    let raw = random::random_bytes(16);
    format!("{prefix}{}", hex::encode(raw))
}

pub fn hash_token(plain: &str) -> String {
    let mut h = Sha256::new();
    h.update(plain.as_bytes());
    hex::encode(h.finalize())
}

pub fn request_digest(value: &Value) -> String {
    match serde_json::to_string(value) {
        Ok(encoded) => hash_token(&encoded),
        Err(_) => String::new(),
    }
}

pub fn verify_pkce(method: &str, challenge: &str, verifier: &str) -> Result<(), &'static str> {
    if !method.trim().eq_ignore_ascii_case(PKCE_S256) {
        return Err(ERR_PKCE_INVALID);
    }
    let challenge = challenge.trim();
    let verifier = verifier.trim();
    if challenge.is_empty() || verifier.is_empty() {
        return Err(ERR_PKCE_INVALID);
    }
    let mut h = Sha256::new();
    h.update(verifier.as_bytes());
    let encoded = URL_SAFE_NO_PAD.encode(h.finalize());
    if encoded != challenge {
        return Err(ERR_PKCE_INVALID);
    }
    Ok(())
}

pub fn parse_redirect_uri(raw: &str) -> Result<Url, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ERR_REDIRECT_INVALID);
    }
    let parsed = Url::parse(trimmed).map_err(|_| ERR_REDIRECT_INVALID)?;
    if parsed.host_str().is_none() || parsed.fragment().is_some() {
        return Err(ERR_REDIRECT_INVALID);
    }
    match parsed.scheme().to_ascii_lowercase().as_str() {
        "https" => Ok(parsed),
        "http" => {
            let host = parsed
                .host_str()
                .unwrap_or("")
                .trim_matches(['[', ']'])
                .to_ascii_lowercase();
            if host == "127.0.0.1" || host == "localhost" || host == "::1" {
                Ok(parsed)
            } else {
                Err(ERR_REDIRECT_INVALID)
            }
        }
        _ => Err(ERR_REDIRECT_INVALID),
    }
}

pub fn exact_redirect_match(allowed: &[String], candidate: &str) -> bool {
    let Ok(norm) = parse_redirect_uri(candidate) else {
        return false;
    };
    let want = norm.as_str();
    allowed.iter().any(|item| {
        parse_redirect_uri(item)
            .map(|p| p.as_str() == want)
            .unwrap_or(false)
    })
}

pub fn compact_strings<I, S>(values: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for val in values {
        let trimmed = val.as_ref().trim();
        if trimmed.is_empty() {
            continue;
        }
        if seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    out
}

pub fn split_json_list(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if let Ok(items) = serde_json::from_str::<Vec<String>>(trimmed) {
        return compact_strings(items);
    }
    compact_strings(trimmed.split(','))
}

pub fn encode_json_list(values: &[String]) -> String {
    serde_json::to_string(&compact_strings(values)).unwrap_or_else(|_| "[]".to_string())
}

pub fn parse_target_uuids(raw: &str) -> Vec<String> {
    split_json_list(raw)
}

pub fn encode_target_uuids(ids: &[String]) -> String {
    encode_json_list(ids)
}

pub fn resource_url(base: &str) -> String {
    format!("{}/mcp", base.trim().trim_end_matches('/'))
}

pub fn same_resource(got: &str, want: &str) -> bool {
    got.trim().trim_end_matches('/') == want.trim().trim_end_matches('/')
}

pub fn public_base_url(scheme: &str, host: &str) -> String {
    let sch = if scheme.trim().eq_ignore_ascii_case("https") {
        "https"
    } else {
        "http"
    };
    format!("{sch}://{}", host.trim())
}

pub fn request_is_https(headers: &HeaderMap, peer: Option<SocketAddr>, direct_tls: bool) -> bool {
    if direct_tls {
        return true;
    }
    let Some(addr) = peer else {
        return false;
    };
    if !requestscheme::is_private_proxy(addr.ip()) {
        return false;
    }
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim().eq_ignore_ascii_case("https"))
        .unwrap_or(false)
}

pub fn request_host_from_parts(headers: &HeaderMap, uri: &Uri) -> String {
    if let Some(h) = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return h.to_string();
    }
    uri.authority()
        .map(|a| a.as_str().to_string())
        .unwrap_or_default()
}

pub fn instance_base(
    headers: &HeaderMap,
    uri: &Uri,
    peer: Option<SocketAddr>,
    direct_tls: bool,
) -> String {
    let scheme = if request_is_https(headers, peer, direct_tls) {
        "https"
    } else {
        "http"
    };
    public_base_url(scheme, &request_host_from_parts(headers, uri))
}

pub fn instance_resource(
    headers: &HeaderMap,
    uri: &Uri,
    peer: Option<SocketAddr>,
    direct_tls: bool,
) -> String {
    resource_url(&instance_base(headers, uri, peer, direct_tls))
}

pub fn min_time(values: &[DateTime<Utc>]) -> Option<DateTime<Utc>> {
    let mut earliest: Option<DateTime<Utc>> = None;
    for &v in values {
        if v == DateTime::UNIX_EPOCH {
            continue;
        }
        if earliest.map_or(true, |cur| v < cur) {
            earliest = Some(v);
        }
    }
    earliest
}

pub fn first_non_empty<'a>(values: &[&'a str]) -> &'a str {
    for &v in values {
        let t = v.trim();
        if !t.is_empty() {
            return t;
        }
    }
    ""
}
