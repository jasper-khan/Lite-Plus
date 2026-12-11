use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const CORE_XRAY: &str = "xray";
pub const CORE_SING_BOX: &str = "sing-box";

pub const USER_ACTIVE: &str = "active";
pub const USER_DISABLED: &str = "disabled";
pub const USER_EXPIRED: &str = "expired";
pub const USER_KIND_RELAY: &str = "relay";
pub const RELAY_USERNAME_PREFIX: &str = "__relay__";

pub const CMD_PENDING: &str = "pending";
pub const CMD_SENT: &str = "sent";
pub const CMD_APPLIED: &str = "applied";
pub const CMD_FAILED: &str = "failed";
pub const CMD_SUPERSEDED: &str = "superseded";

pub const CERT_PENDING: &str = "pending";
pub const CERT_ISSUED: &str = "issued";
pub const CERT_FAILED: &str = "failed";

pub const CERT_SOURCE_ACME: &str = "acme";
pub const CERT_SOURCE_FILE: &str = "file";
pub const CERT_SOURCE_ROOT: &str = "root";

pub const EXTRA_LINK_KIND_LINK: &str = "link";
pub const EXTRA_LINK_KIND_SUBSCRIPTION: &str = "subscription";

pub fn is_zero_time(t: &DateTime<Utc>) -> bool {
    t.timestamp() == 0 && t.timestamp_subsec_nanos() == 0
}

pub fn is_relay_user(kind: &str, username: &str) -> bool {
    if kind.trim().eq_ignore_ascii_case(USER_KIND_RELAY) {
        return true;
    }
    username.trim().starts_with(RELAY_USERNAME_PREFIX)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Inbound {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub node_uuid: String,
    #[serde(default)]
    pub core: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub listen: String,
    #[serde(default)]
    pub port: i32,
    #[serde(default)]
    pub sort_index: i32,
    #[serde(default)]
    pub settings_json: String,
    #[serde(default)]
    pub stream_json: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Outbound {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub node_uuid: String,
    #[serde(default)]
    pub core: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub settings_json: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Route {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub node_uuid: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub priority: i32,
    #[serde(default)]
    pub rule_json: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ForwardChain {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub strategy: String,
    #[serde(default)]
    pub backup_direct: bool,
    #[serde(default)]
    pub fallback_direct: bool,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ForwardLanding {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub chain_id: String,
    #[serde(default)]
    pub landing_inbound_id: String,
    #[serde(default)]
    pub sort_index: i32,
    #[serde(default)]
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ForwardLink {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub chain_id: String,
    #[serde(default)]
    pub source_inbound_id: String,
    #[serde(default)]
    pub outbound_id: String,
    #[serde(default)]
    pub route_id: String,
    #[serde(default)]
    pub sort_index: i32,
    #[serde(default)]
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Grant {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub user_id: String,
    #[serde(default)]
    pub inbound_id: String,
    #[serde(default)]
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NodeUser {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub node_uuid: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub traffic_reset_day: i32,
    #[serde(default)]
    pub traffic_reset_cycle: String,
    #[serde(default)]
    pub rate_limit_bps: i64,
    #[serde(default)]
    pub device_limit: i32,
    #[serde(default)]
    pub quota_bytes: i64,
    #[serde(default)]
    pub used_bytes: i64,
    #[serde(skip)]
    pub last_usage_op: String,
    #[serde(default)]
    pub flow: String,
    #[serde(default)]
    pub shared_pool_id: String,
    #[serde(default)]
    pub last_seen_at: Option<DateTime<Utc>>,
    #[serde(skip)]
    pub ips_cleared_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Credential {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub user_id: String,
    #[serde(default)]
    pub kind: String,
    #[serde(skip)]
    pub secret_hash: String,
    #[serde(default)]
    pub secret_hint: String,
    #[serde(skip)]
    pub secret_material: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub uuid: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Plan {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub traffic_bytes: i64,
    #[serde(default)]
    pub duration_days: i32,
    #[serde(default)]
    pub rate_limit_bps: i64,
    #[serde(default)]
    pub device_limit: i32,
    #[serde(default)]
    pub shared_pool: bool,
    #[serde(default)]
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Assignment {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub user_id: String,
    #[serde(default)]
    pub plan_id: String,
    #[serde(default)]
    pub starts_at: DateTime<Utc>,
    #[serde(default)]
    pub ends_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub traffic_bytes: i64,
    #[serde(default)]
    pub rate_limit_bps: i64,
    #[serde(default)]
    pub device_limit: i32,
    #[serde(default)]
    pub operation_id: String,
    #[serde(default)]
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct QuotaLedger {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub user_id: String,
    #[serde(default)]
    pub delta: i64,
    #[serde(default)]
    pub reason: String,
    #[serde(default, rename = "operation_id")]
    pub op_id: String,
    #[serde(default)]
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Subscription {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub user_id: String,
    #[serde(default)]
    pub token: String,
    #[serde(skip)]
    pub token_hash: String,
    #[serde(default)]
    pub format: String,
    #[serde(default)]
    pub auto_detect: bool,
    #[serde(default)]
    pub extra_urls: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SubscriptionTemplate {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SubscriptionTemplateBinding {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub scope_id: String,
    #[serde(default)]
    pub client: String,
    #[serde(default)]
    pub template_id: String,
    #[serde(default)]
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UserExtraLink {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub user_id: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub remark: String,
    #[serde(default)]
    pub name_prefix: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub sort_index: i32,
    #[serde(default)]
    pub last_fetch_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_fetch_error: String,
    #[serde(default)]
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RootCertificate {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub domain: String,
    #[serde(skip)]
    pub key_pem: String,
    #[serde(skip)]
    pub chain_pem: String,
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default)]
    pub issuer: String,
    #[serde(default)]
    pub not_after: Option<DateTime<Utc>>,
    #[serde(default)]
    pub auto_renew: bool,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub last_error: String,
    #[serde(default)]
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Certificate {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub node_uuid: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub root_cert_id: String,
    #[serde(default)]
    pub share_domain: String,
    #[serde(default)]
    pub cover_wildcard: bool,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub issuer: String,
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default)]
    pub not_after: Option<DateTime<Utc>>,
    #[serde(default)]
    pub auto_renew: bool,
    #[serde(default)]
    pub cert_path: String,
    #[serde(default)]
    pub key_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub chain_pem: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub last_error: String,
    #[serde(default)]
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ControlCommand {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub operation_id: String,
    #[serde(default)]
    pub node_uuid: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub payload_json: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub attempts: i32,
    #[serde(default)]
    pub last_error: String,
    #[serde(default)]
    pub acked_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditEvent {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub actor: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Setting {
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NodeProfile {
    #[serde(default)]
    pub node_uuid: String,
    #[serde(default)]
    pub dial_stack: String,
    #[serde(default)]
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UserIP {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub user_id: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub node_uuid: String,
    #[serde(default)]
    pub seen_at: DateTime<Utc>,
    #[serde(default)]
    pub created_at: DateTime<Utc>,
}
