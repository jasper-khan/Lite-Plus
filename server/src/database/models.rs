use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Client {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub uuid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub token: String,
    #[serde(skip_serializing, default)]
    pub previous_token: String,
    #[serde(skip_serializing, default)]
    pub previous_token_expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub cpu_name: String,
    #[serde(default)]
    pub virtualization: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub cpu_cores: i32,
    #[serde(default)]
    pub cpu_physical_cores: i32,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub kernel_version: String,
    #[serde(default)]
    pub gpu_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ipv4: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ipv6: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub region_override: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remark: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub public_remark: String,
    #[serde(default)]
    pub mem_total: i64,
    #[serde(default)]
    pub swap_total: i64,
    #[serde(default)]
    pub disk_total: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
    #[serde(default)]
    pub weight: i32,
    #[serde(default)]
    pub price: f64,
    #[serde(default)]
    pub billing_cycle: i32,
    #[serde(default)]
    pub auto_renewal: bool,
    #[serde(default = "default_currency")]
    pub currency: String,
    #[serde(default)]
    pub expired_at: Option<DateTime<Utc>>,
    #[serde(default = "default_tz")]
    pub expiry_timezone: String,
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub tags: String,
    #[serde(default)]
    pub bandwidth: String,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default)]
    pub remote_protocol: i32,
    #[serde(default)]
    pub remote_control_enabled: bool,
    #[serde(skip_serializing, default)]
    pub remote_control_protected: bool,
    #[serde(default)]
    pub mcp_full: bool,
    #[serde(default)]
    pub mcp_full_version: i32,
    #[serde(default)]
    pub firewall: bool,
    #[serde(default)]
    pub firewall_version: i32,
    #[serde(default)]
    pub service_protection: bool,
    #[serde(default)]
    pub service_protection_version: i32,
    #[serde(default)]
    pub traffic_limit: i64,
    #[serde(default = "default_traffic_type")]
    pub traffic_limit_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_reset_day: Option<i32>,
    #[serde(default = "default_reset_time")]
    pub traffic_reset_time: String,
    #[serde(default = "default_tz")]
    pub traffic_reset_timezone: String,
    #[serde(default)]
    pub traffic_reset_allowance: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub traffic_reset_cycle: String,
    #[serde(default)]
    pub effective_traffic_limit: i64,
    #[serde(default)]
    pub effective_traffic_type: String,
    #[serde(default)]
    pub deployment_status: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

fn default_currency() -> String {
    "$".to_string()
}

fn default_tz() -> String {
    "Asia/Shanghai".to_string()
}

fn default_traffic_type() -> String {
    "sum".to_string()
}

fn default_reset_time() -> String {
    "00:00:00".to_string()
}

#[derive(Debug, Clone)]
pub struct ClientDeploymentProfileRow {
    pub client: String,
    pub config: String,
    pub revision: u64,
    pub delivery_status: String,
    pub delivery_error: String,
    pub saved_at: Option<DateTime<Utc>>,
    pub delivery_updated_at: Option<DateTime<Utc>>,
    pub sent_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Record {
    pub client: String,
    pub time: DateTime<Utc>,
    pub cpu: f32,
    pub gpu: f32,
    pub ram: i64,
    pub ram_total: i64,
    pub swap: i64,
    pub swap_total: i64,
    pub load: f32,
    pub temp: f32,
    pub disk: i64,
    pub disk_total: i64,
    pub net_in: i64,
    pub net_out: i64,
    pub net_total_up: i64,
    pub net_total_down: i64,
    pub traffic_up: i64,
    pub traffic_down: i64,
    #[serde(skip)]
    pub traffic_up_set: bool,
    #[serde(skip)]
    pub traffic_down_set: bool,
    pub process: i32,
    pub connections: i32,
    pub connections_udp: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GpuRecord {
    pub client: String,
    pub time: DateTime<Utc>,
    pub device_index: i32,
    pub device_name: String,
    pub mem_total: i64,
    pub mem_used: i64,
    pub utilization: f32,
    pub temperature: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PingRecord {
    pub client: String,
    pub task_id: u64,
    pub time: DateTime<Utc>,
    pub value: f64,
}

pub const METRIC_CLEANUP_ENTITY: &str = "entity";
pub const METRIC_CLEANUP_PING_TASK: &str = "ping_task";
pub const METRIC_CLEANUP_PING_ASSIGNMENT: &str = "ping_assignment";

#[derive(Debug, Clone)]
pub struct MetricCleanupJob {
    pub id: i64,
    pub kind: String,
    pub entity_id: String,
    pub task_id: u64,
    pub client: String,
    pub attempts: i32,
    pub last_error: String,
}

#[derive(Debug, Clone)]
pub struct TrafficDailyLedger {
    pub client: String,
    pub day: String,
    pub up_bytes: i64,
    pub down_bytes: i64,
}

#[derive(Debug, Clone)]
pub struct TrafficCycleFirstDay {
    pub client: String,
    pub cycle: String,
    pub day: String,
    pub up_bytes: i64,
    pub down_bytes: i64,
    pub covered_until: Option<DateTime<Utc>>,
    pub sealed: bool,
    pub recovered: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub uuid: String,
    pub username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub passwd: String,
    #[serde(default)]
    pub sso_type: String,
    #[serde(default)]
    pub sso_id: String,
    #[serde(skip_serializing, default)]
    pub two_factor: String,
    #[serde(skip_serializing, default)]
    pub two_factor_counter: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub language: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub color: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub avatar_version: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub uuid: String,
    pub session: String,
    pub user_agent: String,
    pub ip: String,
    pub login_method: String,
    pub latest_online: DateTime<Utc>,
    pub latest_user_agent: String,
    pub latest_ip: String,
    pub expires: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyCredential {
    pub id: String,
    pub user_uuid: String,
    pub rp_id: String,
    pub credential_id: String,
    pub name: String,
    #[serde(skip_serializing)]
    pub credential_data: Vec<u8>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub aaguid: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub creation_user_agent: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<i64>,
    pub ip: String,
    pub uuid: String,
    pub message: String,
    pub msg_type: String,
    pub time: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcProvider {
    pub name: String,
    pub addition: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageSenderProvider {
    pub name: String,
    pub addition: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThemeConfiguration {
    pub short: String,
    pub data: String,
}

pub const THEME_CONFIGURATION_MANAGED: &str = "managed";
pub const THEME_CONFIGURATION_RAW: &str = "raw";
pub const THEME_CONFIGURATION_REDIRECT: &str = "redirect";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Theme {
    #[serde(default)]
    pub name: Value,
    #[serde(default)]
    pub short: String,
    #[serde(default)]
    pub description: Value,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub author: Value,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub preview: String,
    #[serde(default)]
    pub configuration: ThemeConfigDecl,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ThemeConfigDecl {
    #[serde(default, rename = "type")]
    pub config_type: String,
    #[serde(default)]
    pub icon: String,
    #[serde(default)]
    pub name: Value,
    #[serde(default)]
    pub data: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ManagedThemeConfigurationItem {
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub name: Value,
    #[serde(default)]
    pub required: bool,
    #[serde(default, rename = "type")]
    pub item_type: String,
    #[serde(default)]
    pub options: String,
    #[serde(default)]
    pub default: Value,
    #[serde(default)]
    pub help: Value,
}

impl Theme {
    pub fn configuration_type(&self) -> String {
        let t = self.configuration.config_type.trim().to_ascii_lowercase();
        if t.is_empty() {
            THEME_CONFIGURATION_MANAGED.to_string()
        } else {
            t
        }
    }

    pub fn validate_configuration(&self) -> Result<(), String> {
        match self.configuration_type().as_str() {
            THEME_CONFIGURATION_MANAGED => Ok(()),
            THEME_CONFIGURATION_RAW => {
                let valid = self
                    .configuration
                    .data
                    .as_str()
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false);
                if !valid {
                    Err("raw 类型主题需要在 configuration.data 中提供 HTML 字符串".to_string())
                } else {
                    Ok(())
                }
            }
            THEME_CONFIGURATION_REDIRECT => {
                if normalize_theme_redirect_target(&self.configuration.data).is_none() {
                    Err("redirect 类型主题需要在 configuration.data 中提供站内相对路径".to_string())
                } else {
                    Ok(())
                }
            }
            other => Err(format!("不支持的主题类型: {other}")),
        }
    }
}

pub fn is_localized_text(val: &Value) -> bool {
    match val {
        Value::String(s) => !s.trim().is_empty(),
        Value::Object(map) => map
            .values()
            .any(|v| v.as_str().map(|s| !s.trim().is_empty()).unwrap_or(false)),
        _ => false,
    }
}

pub fn normalize_theme_redirect_target(data: &Value) -> Option<String> {
    let target = data.as_str()?.trim();
    if target.is_empty() || target.contains('\\') || target.starts_with("//") {
        return None;
    }
    if target.contains("://") || url::Url::parse(target).is_ok() {
        return None;
    }
    let before_sep = target.split(['/', '?', '#']).next().unwrap_or("");
    if before_sep.contains(':') {
        return None;
    }
    let (path_and_query, frag) = match target.split_once('#') {
        Some((l, r)) => (l, Some(r)),
        None => (target, None),
    };
    let (raw_path, query) = match path_and_query.split_once('?') {
        Some((l, r)) => (l, Some(r)),
        None => (path_and_query, None),
    };
    let mut clean_input = raw_path;
    if clean_input.starts_with('/') {
        clean_input = clean_input.trim_start_matches('/');
    } else {
        while let Some(rest) = clean_input.strip_prefix("../") {
            clean_input = rest;
        }
    }
    let mut segments = Vec::new();
    for seg in clean_input.split('/') {
        if seg == ".." {
            return None;
        }
        if seg.is_empty() || seg == "." {
            continue;
        }
        segments.push(seg);
    }
    let clean_path = if segments.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segments.join("/"))
    };
    let mut out = clean_path;
    if let Some(q) = query {
        if !q.is_empty() {
            out.push('?');
            out.push_str(q);
        }
    }
    if let Some(f) = frag {
        if !f.is_empty() {
            out.push('#');
            out.push_str(f);
        }
    }
    Some(out)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Clipboard {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub weight: i32,
    #[serde(default)]
    pub remark: String,
    #[serde(default = "default_utc_now")]
    pub created_at: DateTime<Utc>,
    #[serde(default = "default_utc_now")]
    pub updated_at: DateTime<Utc>,
}

fn default_utc_now() -> DateTime<Utc> {
    Utc::now()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Task {
    pub task_id: String,
    pub clients: Vec<String>,
    pub command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskResult {
    pub task_id: String,
    pub client: String,
    pub result: String,
    pub exit_code: Option<i32>,
    pub finished_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

pub const SCHEDULED_EXEC_REASON_SECURITY: &str = "security";
pub const SCHEDULED_EXEC_REASON_REMOTE_OFF: &str = "remote_off";
pub const SCHEDULED_EXEC_RUN_DISPATCHED: &str = "dispatched";
pub const SCHEDULED_EXEC_RUN_SKIPPED: &str = "skipped";
pub const SCHEDULED_EXEC_RUN_FAILED: &str = "failed";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduledExec {
    pub id: String,
    pub name: String,
    pub command: String,
    pub clients: Vec<String>,
    #[serde(skip_serializing)]
    pub owner_user_uuid: String,
    pub enabled: bool,
    pub disabled_reason: String,
    pub kind: String,
    pub interval_minutes: i32,
    pub time_of_day: String,
    pub weekday: i32,
    pub weekdays: String,
    pub month_day: i32,
    pub last_run_at: Option<DateTime<Utc>>,
    pub next_run_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing)]
    pub sort_order: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduledExecRun {
    pub id: String,
    pub schedule_id: String,
    pub task_id: String,
    pub status: String,
    pub note: String,
    pub sent: i32,
    pub queued: i32,
    pub offline: i32,
    pub failed: i32,
    pub started_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpLease {
    pub id: String,
    pub owner_user_uuid: String,
    #[serde(skip_serializing)]
    pub owner_login_session_hash: String,
    pub oauth_client_id: String,
    pub authorization_request_id: String,
    pub token_family_id: String,
    pub target_uuids: String,
    pub all_nodes: bool,
    pub mode: String,
    pub note: String,
    pub max_concurrency: i32,
    pub status: String,
    pub policy_version: i32,
    pub long_term: bool,
    pub revocation_reason: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpToken {
    #[serde(skip_serializing)]
    pub hash: String,
    pub kind: String,
    pub family_id: String,
    pub lease_id: String,
    pub client_id: String,
    pub redirect_uri: String,
    #[serde(skip_serializing)]
    pub code_challenge: String,
    #[serde(skip_serializing)]
    pub code_challenge_method: String,
    pub resource: String,
    pub used: bool,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpClient {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: String,
    pub token_endpoint_auth_method: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpAuthorizationRequest {
    pub id: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub state: String,
    #[serde(skip_serializing)]
    pub code_challenge: String,
    #[serde(skip_serializing)]
    pub code_challenge_method: String,
    pub resource: String,
    pub scope: String,
    pub owner_user_uuid: String,
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpOperation {
    pub id: String,
    pub lease_id: String,
    pub agent_uuid: String,
    pub tool_name: String,
    pub client_request_id: String,
    pub idempotency_key: String,
    pub request_digest: String,
    pub state: String,
    pub exit_code: i32,
    #[serde(skip_serializing)]
    pub output: String,
    pub truncated: bool,
    pub deadline: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

// ============================================================================
// Batch S5: Firewall & Service Protection DB Models
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientFirewallIntent {
    #[serde(skip)]
    pub client: String,
    pub revision: u64,
    #[serde(rename = "block_ping_v4")]
    pub block_ping4: bool,
    #[serde(rename = "block_ping_v6")]
    pub block_ping6: bool,
    #[serde(rename = "default_deny_v4")]
    pub default_deny4: bool,
    #[serde(rename = "default_deny_v6")]
    pub default_deny6: bool,
    pub ssh_port: String,
    #[serde(skip)]
    pub omit_keep: String,
    #[serde(skip)]
    pub rules_json: String,
    pub delivery_status: String,
    pub delivery_error: String,
    pub applied_revision: u64,
    #[serde(skip)]
    pub snapshot_json: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery_updated_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientProtectionConfig {
    #[serde(skip)]
    pub client: String,
    pub revision: u64,
    pub enabled: bool,
    pub runtime_wanted: bool,
    #[serde(skip)]
    pub whitelist_json: String,
    #[serde(skip)]
    pub sources_json: String,
    #[serde(skip)]
    pub policies_json: String,
    pub delivery_status: String,
    pub delivery_error: String,
    pub applied_revision: u64,
    #[serde(skip)]
    pub capability_json: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capability_at: Option<DateTime<Utc>>,
    #[serde(skip)]
    pub report_json: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery_updated_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectionGroup {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub revision: u64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectionGroupMember {
    #[serde(skip)]
    pub id: i64,
    pub group_id: String,
    pub client: String,
    pub applied_revision: u64,
    pub delivery_status: String,
    pub delivery_error: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectionGroupLeave {
    pub group_id: String,
    pub client: String,
    pub revision: u64,
    pub delivery_status: String,
    pub delivery_error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery_updated_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectionBan {
    pub ban_id: String,
    pub event_id: String,
    pub ip: String,
    pub source_node: String,
    pub policy_id: String,
    pub reason_type: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub group_id: String,
    pub status: String,
    pub revoked_revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectionRevokeRow {
    pub group_id: String,
    pub ip: String,
    pub revision: u64,
    pub reset_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectionUpgradeOp {
    pub id: String,
    pub client: String,
    pub phase: String,
    pub started_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
    pub result: String,
    pub error: String,
    pub request_id: String,
}
