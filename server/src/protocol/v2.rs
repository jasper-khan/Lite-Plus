use chrono::{DateTime, Datelike, Duration as ChronoDuration, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::net::IpAddr;

pub const VERSION: &str = "2.0";

pub const METHOD_AGENT_REPORT: &str = "agent.report";
pub const METHOD_AGENT_BASIC_INFO: &str = "agent.basicInfo";
pub const METHOD_AGENT_PING_RESULT: &str = "agent.pingResult";
pub const METHOD_AGENT_ROUTE_RESULT: &str = "agent.routeResult";
pub const METHOD_AGENT_TASK_RESULT: &str = "agent.taskResult";
pub const METHOD_AGENT_EXEC: &str = "agent.exec";
pub const METHOD_AGENT_MCP_EXEC: &str = "agent.mcp.exec";
pub const METHOD_AGENT_MCP_CANCEL: &str = "agent.mcp.cancel";
pub const METHOD_AGENT_MCP_RENEW: &str = "agent.mcp.renew";
pub const METHOD_AGENT_MCP_REVOKE: &str = "agent.mcp.revoke";
pub const METHOD_AGENT_MCP_FILE: &str = "agent.mcp.file";
pub const METHOD_AGENT_PING: &str = "agent.ping";
pub const METHOD_AGENT_ROUTE: &str = "agent.route";
pub const METHOD_AGENT_MESSAGE: &str = "agent.message";
pub const METHOD_AGENT_EVENT: &str = "agent.event";
pub const METHOD_AGENT_REMOTE: &str = "agent.remote.request";
pub const METHOD_AGENT_CONFIG: &str = "agent.config";
pub const METHOD_AGENT_CONFIG_RESULT: &str = "agent.configResult";
pub const METHOD_AGENT_PULL: &str = "agent.pull";
pub const METHOD_NODEMGT_CONTROL: &str = "nodemgt.control";
pub const METHOD_NODEMGT_PROBE: &str = "nodemgt.probe";
pub const METHOD_NODEMGT_CONTROL_RESULT: &str = "nodemgt.controlResult";
pub const METHOD_NODEMGT_USAGE: &str = "nodemgt.usage";
pub const METHOD_NODEMGT_PRESENCE: &str = "nodemgt.presence";
pub const METHOD_AGENT_FIREWALL_SNAPSHOT: &str = "agent.firewall.snapshot";
pub const METHOD_AGENT_FIREWALL_APPLY: &str = "agent.firewall.apply";
pub const METHOD_AGENT_FIREWALL_ADOPT: &str = "agent.firewall.adopt";
pub const METHOD_AGENT_FIREWALL_INSTALL: &str = "agent.firewall.install";
pub const METHOD_AGENT_FIREWALL_RESULT: &str = "agent.firewall.result";
pub const METHOD_AGENT_PROTECTION_PRECHECK: &str = "agent.protection.precheck";
pub const METHOD_AGENT_PROTECTION_UPGRADE: &str = "agent.protection.upgrade";
pub const METHOD_AGENT_PROTECTION_APPLY_CONFIG: &str = "agent.protection.applyConfig";
pub const METHOD_AGENT_PROTECTION_BAN: &str = "agent.protection.ban";
pub const METHOD_AGENT_PROTECTION_UNBAN: &str = "agent.protection.unban";
pub const METHOD_AGENT_PROTECTION_GROUP_SNAPSHOT: &str = "agent.protection.groupSnapshot";
pub const METHOD_AGENT_PROTECTION_PREVIEW: &str = "agent.protection.preview";
pub const METHOD_AGENT_PROTECTION_RESULT: &str = "agent.protection.result";
pub const METHOD_AGENT_PROTECTION_REPORT: &str = "agent.protection.report";

pub const CAPABILITY_MCP_FULL: &str = "mcp_full";
pub const MCP_FULL_VERSION: i32 = 1;
pub const CAPABILITY_FIREWALL: &str = "firewall";
pub const FIREWALL_VERSION: i32 = 1;
pub const CAPABILITY_SERVICE_PROTECTION: &str = "service_protection";
pub const SERVICE_PROTECTION_VERSION: i32 = 1;

pub const TASK_RESULT_STATUS_FINISHED: &str = "finished";
pub const TASK_RESULT_STATUS_INTERRUPTED: &str = "interrupted";
pub const INTERRUPTED_TASK_RESULT_TEXT: &str = "execution status unknown";
pub const DELIVERY_TIMEOUT_TASK_RESULT: &str = "delivery timeout";
pub const REMOTE_MANAGEMENT_CLOSED_TASK_RESULT: &str = "远程管理已关闭，任务未投递/已取消";
pub const SCHEDULED_EXEC_STOPPED_TASK_RESULT: &str = "定时任务已停用，命令未投递/已取消";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Report {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub uuid: String,
    #[serde(default)]
    pub cpu: CpuReport,
    #[serde(default)]
    pub ram: RamReport,
    #[serde(default)]
    pub swap: RamReport,
    #[serde(default)]
    pub load: LoadReport,
    #[serde(default)]
    pub disk: DiskReport,
    #[serde(default)]
    pub network: NetworkReport,
    #[serde(default)]
    pub connections: ConnectionsReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu: Option<GpuDetailReport>,
    #[serde(default)]
    pub uptime: i64,
    #[serde(default)]
    pub process: i32,
    #[serde(default)]
    pub message: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub method: String,
    #[serde(default = "default_utc_epoch")]
    pub updated_at: DateTime<Utc>,
}

fn default_utc_epoch() -> DateTime<Utc> {
    DateTime::UNIX_EPOCH
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    let opt = Option::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CpuReport {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub cores: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub arch: String,
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub usage: f64,
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

fn is_zero_f64(v: &f64) -> bool {
    *v == 0.0
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GpuDetailReport {
    #[serde(default)]
    pub count: i32,
    #[serde(default)]
    pub average_usage: f64,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub detailed_info: Vec<GpuDeviceInfo>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GpuDeviceInfo {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub memory_total: i64,
    #[serde(default)]
    pub memory_used: i64,
    #[serde(default)]
    pub utilization: f64,
    #[serde(default)]
    pub temperature: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RamReport {
    #[serde(default)]
    pub total: i64,
    #[serde(default)]
    pub used: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LoadReport {
    #[serde(default)]
    pub load1: f64,
    #[serde(default)]
    pub load5: f64,
    #[serde(default)]
    pub load15: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiskReport {
    #[serde(default)]
    pub total: i64,
    #[serde(default)]
    pub used: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkReport {
    #[serde(default)]
    pub up: i64,
    #[serde(default)]
    pub down: i64,
    #[serde(default, rename = "totalUp")]
    pub total_up: i64,
    #[serde(default, rename = "totalDown")]
    pub total_down: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConnectionsReport {
    #[serde(default)]
    pub tcp: i32,
    #[serde(default)]
    pub udp: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    #[serde(default)]
    pub jsonrpc: String,
    #[serde(default)]
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Response {
    pub jsonrpc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl Response {
    pub fn success(id: Option<Value>, result: Value) -> Self {
        Self {
            jsonrpc: VERSION.to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn error(id: Option<Value>, code: i32, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            jsonrpc: VERSION.to_string(),
            id,
            result: None,
            error: Some(RpcError {
                code,
                message: message.into(),
                data,
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub id: String,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    #[serde(skip)]
    pub handed_off: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReportParams {
    #[serde(default)]
    pub report: Report,
    #[serde(default, deserialize_with = "deserialize_null_default", skip_serializing_if = "Vec::is_empty")]
    pub ack_event_ids: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BasicInfoParams {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub info: serde_json::Map<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_state: Option<ConfigParams>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_result: Option<ConfigResultParams>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub platform: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PingResultParams {
    #[serde(default)]
    pub task_id: u64,
    #[serde(default)]
    pub ping_type: String,
    #[serde(default)]
    pub value: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_ms: Option<f64>,
    #[serde(default = "default_utc_epoch")]
    pub finished_at: DateTime<Utc>,
}

impl PingResultParams {
    pub fn latency_ms(&self) -> f64 {
        self.value_ms.unwrap_or(self.value)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaskResultParams {
    #[serde(default)]
    pub task_id: String,
    #[serde(default)]
    pub result: String,
    #[serde(default)]
    pub exit_code: i32,
    #[serde(default = "default_utc_epoch")]
    pub finished_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub status: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PullParams {
    #[serde(default, deserialize_with = "deserialize_null_default", skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default", skip_serializing_if = "HashMap::is_empty")]
    pub capability_versions: HashMap<String, i32>,
    #[serde(default, deserialize_with = "deserialize_null_default", skip_serializing_if = "Vec::is_empty")]
    pub ack_event_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_event_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ConfigParams {
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub month_rotate: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub month_rotate_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub month_rotate_timezone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_nics: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_nics: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_mountpoints: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_include_cache: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_gpu: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConfigResultParams {
    #[serde(default)]
    pub revision: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub event_id: String,
    #[serde(default)]
    pub status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MessageParams {
    #[serde(default)]
    pub r#type: String,
    #[serde(default)]
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EventParams {
    #[serde(default)]
    pub r#type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PingParams {
    #[serde(rename = "ping_task_id")]
    pub task_id: u64,
    #[serde(rename = "ping_type")]
    pub r#type: String,
    #[serde(rename = "ping_target")]
    pub target: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouteParams {
    pub task_id: u64,
    pub protocol: String,
    pub target: String,
    pub ip_version: i32,
    pub max_hops: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouteHop {
    #[serde(default)]
    pub ttl: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ip: String,
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub latency_ms: f64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub timeout: bool,
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouteResultParams {
    #[serde(default)]
    pub task_id: u64,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub ip_version: i32,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub hops: Vec<RouteHop>,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub resolved_target_ip: String,
    #[serde(default)]
    pub target_reached: bool,
    #[serde(default = "default_utc_epoch")]
    pub finished_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExecParams {
    pub task_id: String,
    pub command: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RemoteRequestParams {
    pub request_id: String,
    pub ticket: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpExecParams {
    pub task_id: String,
    pub lease_id: String,
    pub operation_id: String,
    pub agent_uuid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mode: String,
    pub command: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cwd: String,
    pub expires_at: DateTime<Utc>,
    pub operation_deadline: DateTime<Utc>,
    pub execution_lease_deadline: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub request_digest: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct McpCancelParams {
    pub operation_id: String,
    pub lease_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpRenewParams {
    pub lease_id: String,
    pub execution_lease_deadline: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct McpRevokeParams {
    pub lease_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpFileParams {
    pub task_id: String,
    pub lease_id: String,
    pub operation_id: String,
    pub request: Value,
    pub expires_at: DateTime<Utc>,
    pub operation_deadline: DateTime<Utc>,
    pub execution_lease_deadline: DateTime<Utc>,
}

// ============================================================================
// Firewall v2 protocol (1:1 with protocol/v2/firewall.go & firewall_policy.go)
// ============================================================================

pub const FIREWALL_ACTION_ALLOW: &str = "allow";
pub const FIREWALL_ACTION_DENY: &str = "deny";
pub const FIREWALL_PROTO_TCP: &str = "tcp";
pub const FIREWALL_PROTO_UDP: &str = "udp";
pub const FIREWALL_PROTO_BOTH: &str = "both";
pub const FIREWALL_STACK_V4: &str = "v4";
pub const FIREWALL_STACK_V6: &str = "v6";

pub const FIREWALL_ORIGIN_WEB: &str = "web";
pub const FIREWALL_ORIGIN_IMPORTED: &str = "imported";
pub const FIREWALL_ORIGIN_INBOUND: &str = "inbound";
pub const FIREWALL_ORIGIN_FILE: &str = "file";
pub const FIREWALL_ORIGIN_HOST: &str = "host";
pub const FIREWALL_ORIGIN_KEEP: &str = "keep";

pub const FIREWALL_BACKEND_NFT: &str = "nft";
pub const FIREWALL_BACKEND_IPTABLES: &str = "iptables";
pub const FIREWALL_BACKEND_UFW: &str = "ufw";
pub const FIREWALL_BACKEND_FIREWALLD: &str = "firewalld";
pub const FIREWALL_BACKEND_WINDOWS: &str = "windows";
pub const FIREWALL_BACKEND_NONE: &str = "none";

pub const FIREWALL_STATUS_OK: &str = "ok";
pub const FIREWALL_STATUS_ERROR: &str = "error";
pub const FIREWALL_STATUS_UNSUPPORTED: &str = "unsupported";
pub const FIREWALL_STATUS_ROLLED_BACK: &str = "rolled_back";
pub const FIREWALL_KIND_SNAPSHOT: &str = "snapshot";
pub const FIREWALL_KIND_APPLY: &str = "apply";
pub const FIREWALL_KIND_ADOPT: &str = "adopt";
pub const FIREWALL_KIND_INSTALL: &str = "install";

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRule {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub port: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    #[serde(default)]
    pub stack: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub origin: String,
    #[serde(default)]
    pub priority: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub inbound_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host_key: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallIntent {
    #[serde(default)]
    pub revision: u64,
    #[serde(default, rename = "block_ping_v4")]
    pub block_ping4: bool,
    #[serde(default, rename = "block_ping_v6")]
    pub block_ping6: bool,
    #[serde(default, rename = "default_deny_v4")]
    pub default_deny4: bool,
    #[serde(default, rename = "default_deny_v6")]
    pub default_deny6: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ssh_port: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub omit_keep: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub rules: Vec<FirewallRule>,
}

/// Copies a one-sided ping/deny switch onto both stacks (1:1 with v2.UnifyPairedPolicy).
pub fn unify_paired_policy(intent: &mut FirewallIntent) {
    if intent.default_deny4 || intent.default_deny6 {
        intent.default_deny4 = true;
        intent.default_deny6 = true;
    }
    if intent.block_ping4 || intent.block_ping6 {
        intent.block_ping4 = true;
        intent.block_ping6 = true;
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallHole {
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub port: String,
    #[serde(default)]
    pub stack: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallHostRule {
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub adoptable: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub action: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub protocol: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub port: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stack: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub raw: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FirewallSnapshotParams {
    #[serde(default)]
    pub request_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FirewallApplyParams {
    #[serde(default)]
    pub request_id: String,
    #[serde(default)]
    pub intent: FirewallIntent,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub listen_holes: Vec<FirewallHole>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FirewallAdoptParams {
    #[serde(default)]
    pub request_id: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub keys: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FirewallInstallParams {
    #[serde(default)]
    pub request_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FirewallResultParams {
    #[serde(default)]
    pub request_id: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub backend: String,
    #[serde(default)]
    pub privileged: bool,
    #[serde(default)]
    pub supported: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_install_nftables: bool,
    #[serde(default)]
    pub outer_filter: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub outer_hint: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub outer_managers: Vec<String>,
    #[serde(default)]
    pub default_deny_blocked: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub default_deny_block_reason: String,
    #[serde(default, rename = "block_ping_v4")]
    pub block_ping4: bool,
    #[serde(default, rename = "block_ping_v6")]
    pub block_ping6: bool,
    #[serde(default, rename = "default_deny_v4")]
    pub default_deny4: bool,
    #[serde(default, rename = "default_deny_v6")]
    pub default_deny6: bool,
    #[serde(default)]
    pub has_stacks: bool,
    #[serde(default)]
    pub stack_v4: bool,
    #[serde(default)]
    pub stack_v6: bool,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub applied_rules: Vec<FirewallRule>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub keep_rules: Vec<FirewallRule>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub host_rules: Vec<FirewallHostRule>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ssh_port: String,
}

// ============================================================================
// Service Protection v2 protocol (1:1 with protocol/v2/protection.go)
// ============================================================================

pub const PROTECTION_STATUS_OK: &str = "ok";
pub const PROTECTION_STATUS_ERROR: &str = "error";
pub const PROTECTION_STATUS_UNSUPPORTED: &str = "unsupported";

pub const PROTECTION_KIND_PRECHECK: &str = "precheck";
pub const PROTECTION_KIND_UPGRADE: &str = "upgrade";
pub const PROTECTION_KIND_APPLY_CONFIG: &str = "apply_config";
pub const PROTECTION_KIND_BAN: &str = "ban";
pub const PROTECTION_KIND_UNBAN: &str = "unban";
pub const PROTECTION_KIND_GROUP_SNAPSHOT: &str = "group_snapshot";
pub const PROTECTION_KIND_PREVIEW: &str = "preview";
pub const PROTECTION_KIND_REPORT: &str = "report";

pub const PROTECTION_MODE_OBSERVE: &str = "observe";
pub const PROTECTION_MODE_ENFORCE: &str = "enforce";

pub const PROTECTION_LOG_CADDY_JSON: &str = "caddy_json";
pub const PROTECTION_LOG_NGINX_COMBINED: &str = "nginx_combined";
pub const PROTECTION_LOG_NGINX_JSON: &str = "nginx_json";
pub const PROTECTION_LOG_SSHD: &str = "sshd";
pub const PROTECTION_JOURNAL_SSHD: &str = "journal:sshd";

pub const PROTECTION_DEPLOY_DIRECT: &str = "direct";
pub const PROTECTION_DEPLOY_PROXY: &str = "proxy";

pub const PROTECTION_REASON_PATH_SCAN: &str = "path_scan";
pub const PROTECTION_REASON_REQUEST_RATE: &str = "request_rate";
pub const PROTECTION_REASON_SSH_AUTH: &str = "ssh_auth";
pub const PROTECTION_REASON_SHARED: &str = "shared";

pub const PROTECTION_UPGRADE_PHASE_PRECHECK: &str = "precheck";
pub const PROTECTION_UPGRADE_PHASE_INSTALL: &str = "install";
pub const PROTECTION_UPGRADE_PHASE_ENABLE: &str = "enable";
pub const PROTECTION_UPGRADE_PHASE_VERIFY: &str = "verify";
pub const PROTECTION_UPGRADE_PHASE_READY: &str = "ready";
pub const PROTECTION_UPGRADE_PHASE_FAILED: &str = "failed";

pub const PROTECTION_BAN_ACTIVE: &str = "active";
pub const PROTECTION_BAN_EXPIRED: &str = "expired";
pub const PROTECTION_BAN_REVOKED: &str = "revoked";

pub const PROTECTION_DEFAULT_BAN_SEC: i32 = 600;
pub const PROTECTION_BAN_PERMANENT_SEC: i32 = -1;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionFeatures {
    #[serde(default)]
    pub sets_timeout: bool,
    #[serde(default)]
    pub conn_limit: bool,
    #[serde(default)]
    pub meter: bool,
    #[serde(default)]
    pub nflog: bool,
    #[serde(default)]
    pub ipv4: bool,
    #[serde(default)]
    pub ipv6: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionCapability {
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub linux: bool,
    #[serde(default)]
    pub privileged: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub static_backend: String,
    #[serde(default)]
    pub nft_present: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub nft_version: String,
    #[serde(default)]
    pub runtime_ready: bool,
    #[serde(default)]
    pub runtime_enabled: bool,
    #[serde(default)]
    pub can_install: bool,
    #[serde(default)]
    pub can_update: bool,
    #[serde(default)]
    pub can_enable_runtime: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub package_manager: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub missing: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub conflicts: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub manual_hints: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub planned_steps: Vec<String>,
    #[serde(default)]
    pub features: ProtectionFeatures,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub scope_note: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sshd_log_path: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionLogSource {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub format: String,
    #[serde(default)]
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub deploy_mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host_filter: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bind_protocol: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bind_port: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bind_addr: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionPolicy {
    #[serde(default)]
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bind_addr: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub port: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub ban_duration_sec: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group_id: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub syn_rate: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub syn_burst: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub conn_limit: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub request_window_sec: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub request_threshold: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub path_window_sec: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub path_threshold: i32,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub paths: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub path_status: Vec<i32>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionConfig {
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub runtime_enabled: bool,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub whitelist: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub sources: Vec<ProtectionLogSource>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub policies: Vec<ProtectionPolicy>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "HashMap::is_empty"
    )]
    pub counter_reset_at: HashMap<String, String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionBanReason {
    #[serde(default)]
    pub ban_id: String,
    #[serde(default)]
    pub event_id: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_node: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub policy_id: String,
    #[serde(default)]
    pub reason_type: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub status: String,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub observed_revision: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionGroupSnapshot {
    #[serde(default, rename = "group_id")]
    pub group: String,
    #[serde(default)]
    pub revision: u64,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub bans: Vec<ProtectionBanReason>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "HashMap::is_empty"
    )]
    pub revoked: HashMap<String, ProtectionRevoke>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionRevoke {
    #[serde(default)]
    pub revision: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reset_at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionPreviewRecord {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ts: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ip: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub method: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub status: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub transport: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub port: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionSourceStats {
    #[serde(default)]
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_read_at: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub lag_ms: i64,
    #[serde(default)]
    pub parsed: u64,
    #[serde(default)]
    pub dropped: u64,
    #[serde(default)]
    pub errors: u64,
    #[serde(default)]
    pub queue_dropped: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionNflogSample {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ip: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub dport: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub proto: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub prefix: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProtectionRequest {
    #[serde(default)]
    pub request_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProtectionUpgradeParams {
    #[serde(default)]
    pub request_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub op_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProtectionApplyConfigParams {
    #[serde(default)]
    pub request_id: String,
    #[serde(default)]
    pub config: ProtectionConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProtectionBanParams {
    #[serde(default)]
    pub request_id: String,
    #[serde(default)]
    pub reason: ProtectionBanReason,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub observed_revision: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProtectionUnbanParams {
    #[serde(default)]
    pub request_id: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group_id: String,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reset_at: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub local: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProtectionGroupSnapshotParams {
    #[serde(default)]
    pub request_id: String,
    #[serde(default)]
    pub snapshot: ProtectionGroupSnapshot,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProtectionPreviewParams {
    #[serde(default)]
    pub request_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub format: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub limit: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProtectionResultParams {
    #[serde(default)]
    pub request_id: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub op_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub phase: String,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group_id: String,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub group_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability: Option<ProtectionCapability>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub runtime_enabled: bool,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub applied_bans: Vec<ProtectionBanReason>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub preview: Vec<ProtectionPreviewRecord>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub source_stats: Vec<ProtectionSourceStats>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub nflog: Vec<ProtectionNflogSample>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub package_installed: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub runtime_applied: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub restored: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProtectionReportParams {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub hits: Vec<ProtectionBanReason>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub executions: Vec<ProtectionBanReason>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub source_stats: Vec<ProtectionSourceStats>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub nflog: Vec<ProtectionNflogSample>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability: Option<ProtectionCapability>,
    #[serde(default, rename = "config_revision", skip_serializing_if = "is_zero_u64")]
    pub config_rev: u64,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "HashMap::is_empty"
    )]
    pub group_applied: HashMap<String, u64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

pub fn normalize_protection_ip(raw: &str) -> Option<String> {
    let ip: IpAddr = raw.trim().parse().ok()?;
    match ip {
        IpAddr::V4(v4) => Some(v4.to_string()),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                Some(v4.to_string())
            } else {
                Some(v6.to_string())
            }
        }
    }
}

pub fn protection_ip_family(ip: &str) -> &'static str {
    let Ok(parsed) = ip.trim().parse::<IpAddr>() else {
        return "";
    };
    match parsed {
        IpAddr::V4(_) => "v4",
        IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => "v4",
        IpAddr::V6(_) => "v6",
    }
}

pub fn valid_protection_log_format(format: &str) -> bool {
    matches!(
        format.trim(),
        PROTECTION_LOG_CADDY_JSON
            | PROTECTION_LOG_NGINX_COMBINED
            | PROTECTION_LOG_NGINX_JSON
            | PROTECTION_LOG_SSHD
    )
}

pub fn is_protection_journal_path(path: &str) -> bool {
    path.trim() == PROTECTION_JOURNAL_SSHD
}

pub const PROTECTION_AUTO_BAN_REASONS: [&str; 3] = [
    PROTECTION_REASON_PATH_SCAN,
    PROTECTION_REASON_REQUEST_RATE,
    PROTECTION_REASON_SSH_AUTH,
];

pub fn check_protection_ssh_sources(cfg: &ProtectionConfig) -> Result<(), String> {
    let mut sshd = Vec::new();
    let mut by_id: HashMap<&str, &ProtectionLogSource> = HashMap::new();
    for src in &cfg.sources {
        let id = src.id.trim();
        if !id.is_empty() {
            by_id.insert(id, src);
        }
        if src.format.trim() == PROTECTION_LOG_SSHD {
            sshd.push(src);
        }
    }
    if sshd.len() > 1 {
        return Err(
            "同一节点只能接入一条 SSH 日志，journal 和文件日志同时接会把一次失败计两次"
                .to_string(),
        );
    }
    for pol in &cfg.policies {
        let source_id = pol.source_id.trim();
        if let Some(src) = by_id.get(source_id) {
            if src.format.trim() == PROTECTION_LOG_SSHD {
                ssh_policy_matches_source(pol, src)?;
                continue;
            }
        }
        if !source_id.is_empty() || !policy_uses_log_detection(pol) || sshd.len() != 1 {
            continue;
        }
        if ssh_policy_matches_source(pol, sshd[0]).is_ok()
            || auto_log_source_covers_policy(&cfg.sources, pol)
        {
            continue;
        }
        return ssh_policy_matches_source(pol, sshd[0]);
    }
    Ok(())
}

fn policy_uses_log_detection(pol: &ProtectionPolicy) -> bool {
    pol.request_threshold > 0 && pol.request_window_sec > 0
}

fn ssh_policy_matches_source(
    pol: &ProtectionPolicy,
    src: &ProtectionLogSource,
) -> Result<(), String> {
    let proto_raw = pol.protocol.trim().to_ascii_lowercase();
    let proto = if proto_raw.is_empty() {
        FIREWALL_PROTO_TCP
    } else {
        proto_raw.as_str()
    };
    if proto != FIREWALL_PROTO_TCP {
        return Err("SSH 防护策略必须是 TCP".to_string());
    }
    if pol.port.trim() != src.bind_port.trim() {
        return Err("SSH 日志绑定端口必须与防护策略端口一致".to_string());
    }
    Ok(())
}

fn auto_log_source_covers_policy(sources: &[ProtectionLogSource], pol: &ProtectionPolicy) -> bool {
    for src in sources {
        let fmt = src.format.trim();
        if fmt.is_empty() || fmt == PROTECTION_LOG_SSHD {
            continue;
        }
        if src.bind_port.trim().is_empty() {
            continue;
        }
        if log_source_covers_policy(src, pol) {
            return true;
        }
    }
    false
}

fn log_source_covers_policy(src: &ProtectionLogSource, pol: &ProtectionPolicy) -> bool {
    if src.format.trim() == PROTECTION_LOG_SSHD {
        return ssh_policy_matches_source(pol, src).is_ok();
    }
    let proto_raw = pol.protocol.trim().to_ascii_lowercase();
    let proto = if proto_raw.is_empty() {
        FIREWALL_PROTO_TCP
    } else {
        proto_raw.as_str()
    };
    let bind_proto = src.bind_protocol.trim().to_ascii_lowercase();
    if !bind_proto.is_empty() && bind_proto != proto {
        return false;
    }
    let port = pol.port.trim();
    let bind_port = src.bind_port.trim();
    if bind_port.is_empty() || port.is_empty() || port == "*" {
        return true;
    }
    if bind_port.contains(',') {
        return false;
    }
    bind_port == port
}

pub fn protection_ban_never_at() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(9999, 12, 31, 23, 59, 59).unwrap()
}

pub fn normalize_protection_ban_sec(sec: i32) -> i32 {
    if sec < 0 {
        return PROTECTION_BAN_PERMANENT_SEC;
    }
    if sec == 0 {
        return PROTECTION_DEFAULT_BAN_SEC;
    }
    sec
}

pub fn protection_ban_never(exp: DateTime<Utc>) -> bool {
    exp.year() >= 9999
}

pub fn protection_ban_expiry(now: Option<DateTime<Utc>>, sec: i32) -> DateTime<Utc> {
    let sec = normalize_protection_ban_sec(sec);
    if sec < 0 {
        return protection_ban_never_at();
    }
    let base = now.unwrap_or_else(Utc::now);
    base + ChronoDuration::seconds(sec as i64)
}

pub fn format_protection_ban_expiry(now: Option<DateTime<Utc>>, sec: i32) -> String {
    protection_ban_expiry(now, sec).to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_result_deserializes_go_null_hops() {
        let raw = r#"{"task_id":2,"protocol":"icmp","target":"127.0.0.1","ip_version":4,"hops":null,"error":"op not permitted","finished_at":"2026-12-06T08:47:13Z"}"#;
        let parsed: RouteResultParams = serde_json::from_str(raw).expect("parse null hops");
        assert_eq!(parsed.task_id, 2);
        assert!(parsed.hops.is_empty());
        assert_eq!(parsed.error, "op not permitted");
    }
}
