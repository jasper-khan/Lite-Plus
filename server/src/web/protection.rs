use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};
use tokio::sync::oneshot;

use crate::database::clients::ClientService;
use crate::database::config::ConfigStore;
use crate::database::dbcore::DbCore;
use crate::database::metricstore::MetricStoreService;
use crate::database::models::{
    Client, ClientProtectionConfig, ProtectionBan, ProtectionGroup, ProtectionGroupLeave,
    ProtectionGroupMember, ProtectionUpgradeOp,
};
use crate::database::protection as protstore;
use crate::protocol::v2;
use crate::utils::{log, random};
use crate::web::agent::AgentHub;
use crate::web::firewall::{FirewallService, ERR_QUEUE_FULL, ERR_SITE_REMOTE_OFF};
use crate::web::remote::remote_management_enabled;

pub const PRECHECK_WAIT: Duration = Duration::from_secs(60);
pub const UPGRADE_WAIT: Duration = Duration::from_secs(4 * 60);
pub const APPLY_WAIT: Duration = Duration::from_secs(60);
pub const PREVIEW_WAIT: Duration = Duration::from_secs(20);
pub const APPLY_RETRY_SKEW: Duration = Duration::from_secs(10);

const SCOPE_NOTE: &str = "封禁精确源 IP，切断该源全部入站（含已建立连接）；本机主动连出去的回包不封。Docker / 桥接 DNAT 经 FORWARD 的流量不在首版范围内。";

// ============================================================================
// Validation & normalization (1:1 with web/protection/validate.go)
// ============================================================================

pub fn normalize_config(mut cfg: v2::ProtectionConfig) -> Result<v2::ProtectionConfig, String> {
    let mut whitelist = Vec::new();
    let mut seen = HashSet::new();
    for item in &cfg.whitelist {
        let Some(ip) = v2::normalize_protection_ip(item) else {
            return Err("白名单包含无效 IP".to_string());
        };
        if seen.insert(ip.clone()) {
            whitelist.push(ip);
        }
    }
    cfg.whitelist = whitelist;

    for src in &mut cfg.sources {
        *src = normalize_source(src.clone())?;
    }

    let mut ids = HashSet::new();
    for pol in &mut cfg.policies {
        let mut norm = normalize_policy(pol.clone())?;
        if !norm.source_id.is_empty() {
            let mut found = false;
            for src in &cfg.sources {
                if src.id == norm.source_id {
                    found = true;
                    if src.format == v2::PROTECTION_LOG_SSHD {
                        norm.paths.clear();
                        norm.path_threshold = 0;
                        norm.path_window_sec = 0;
                        norm.path_status.clear();
                    }
                    if src.deploy_mode == v2::PROTECTION_DEPLOY_PROXY
                        && norm.mode == v2::PROTECTION_MODE_ENFORCE
                    {
                        return Err(
                            "代理后来源只能观察，不能在本机 nft 执行封禁".to_string()
                        );
                    }
                    if !norm.bind_addr.trim().is_empty() && policy_detects_from_logs(&norm) {
                        source_covers_bind_addr(src, &norm.bind_addr)?;
                    }
                    break;
                }
            }
            if !found {
                return Err("策略引用了不存在的日志来源".to_string());
            }
        } else if !norm.bind_addr.trim().is_empty() && policy_detects_from_logs(&norm) {
            return Err("限定本地地址的请求或路径策略需要指定日志来源".to_string());
        }
        if !ids.insert(norm.id.clone()) {
            return Err("策略 ID 重复".to_string());
        }
        *pol = norm;
    }

    let sshd_count = cfg
        .sources
        .iter()
        .filter(|s| s.format.trim() == v2::PROTECTION_LOG_SSHD)
        .count();
    if sshd_count > 1 {
        return Err(
            "同一节点只能接入一条 SSH 日志，journal 和文件日志同时接会把一次失败计两次"
                .to_string(),
        );
    }
    Ok(cfg)
}

fn normalize_source(mut src: v2::ProtectionLogSource) -> Result<v2::ProtectionLogSource, String> {
    src.id = src.id.trim().to_string();
    src.path = src.path.trim().to_string();
    src.format = src.format.trim().to_string();
    src.deploy_mode = src.deploy_mode.trim().to_string();
    if src.deploy_mode.is_empty() {
        src.deploy_mode = v2::PROTECTION_DEPLOY_DIRECT.to_string();
    }
    if src.deploy_mode != v2::PROTECTION_DEPLOY_DIRECT
        && src.deploy_mode != v2::PROTECTION_DEPLOY_PROXY
    {
        return Err("未知部署模式".to_string());
    }
    if !v2::valid_protection_log_format(&src.format) {
        return Err("不支持的日志格式".to_string());
    }
    if src.format == v2::PROTECTION_LOG_SSHD {
        if src.deploy_mode != v2::PROTECTION_DEPLOY_DIRECT {
            return Err("SSH 日志只能直连检测".to_string());
        }
        src.bind_protocol = src.bind_protocol.trim().to_ascii_lowercase();
        if src.bind_protocol.is_empty() {
            src.bind_protocol = v2::FIREWALL_PROTO_TCP.to_string();
        }
        if src.bind_protocol != v2::FIREWALL_PROTO_TCP {
            return Err("SSH 日志来源需要绑定 TCP".to_string());
        }
        let port = src.bind_port.trim().to_string();
        let n: i32 = port
            .parse()
            .map_err(|_| "SSH 日志来源需要绑定 SSH 端口".to_string())?;
        if !(1..=65535).contains(&n) {
            return Err("SSH 日志来源需要绑定 SSH 端口".to_string());
        }
        src.bind_port = port;
        src.host_filter.clear();
        if v2::is_protection_journal_path(&src.path) {
            src.path = v2::PROTECTION_JOURNAL_SSHD.to_string();
        } else if src.path.is_empty() || !linux_absolute_path(&src.path) {
            return Err("SSH 日志路径必须是绝对路径或 journal:sshd".to_string());
        }
    } else if src.path.is_empty() || !linux_absolute_path(&src.path) {
        return Err("日志路径必须是绝对路径".to_string());
    }
    if src.format == v2::PROTECTION_LOG_NGINX_COMBINED {
        if src.bind_port.trim().is_empty() || src.bind_protocol.trim().is_empty() {
            return Err("Nginx combined 需要绑定协议和端口".to_string());
        }
        if src.bind_port.contains(',') {
            return Err("Nginx combined 不能绑定多个端口".to_string());
        }
    }
    if !src.bind_addr.trim().is_empty() {
        let Some(ip) = v2::normalize_protection_ip(&src.bind_addr) else {
            return Err("日志来源本地地址无效".to_string());
        };
        src.bind_addr = ip;
    }
    Ok(src)
}

fn policy_detects_from_logs(pol: &v2::ProtectionPolicy) -> bool {
    if pol.request_threshold > 0 && pol.request_window_sec > 0 {
        return true;
    }
    !pol.paths.is_empty() && pol.path_threshold > 0 && pol.path_window_sec > 0
}

fn source_covers_bind_addr(src: &v2::ProtectionLogSource, bind: &str) -> Result<(), String> {
    let Some(bind_ip) = v2::normalize_protection_ip(bind) else {
        return Err("本地地址无效".to_string());
    };
    if !src.bind_addr.is_empty() {
        if src.bind_addr != bind_ip {
            return Err("日志来源绑定地址与策略不一致".to_string());
        }
        return Ok(());
    }
    if src.format == v2::PROTECTION_LOG_NGINX_JSON {
        return Ok(());
    }
    Err(
        "限定本地地址的日志策略需要来源绑定该地址，或使用带目标地址的 Nginx JSON".to_string(),
    )
}

fn linux_absolute_path(path: &str) -> bool {
    let path = path.trim();
    if path.is_empty() || path.contains('\\') || path.contains(':') {
        return false;
    }
    path.starts_with('/')
}

fn normalize_policy(mut pol: v2::ProtectionPolicy) -> Result<v2::ProtectionPolicy, String> {
    pol.id = pol.id.trim().to_string();
    pol.name = pol.name.trim().to_string();
    pol.mode = pol.mode.trim().to_string();
    pol.protocol = pol.protocol.trim().to_ascii_lowercase();
    pol.port = pol.port.trim().to_string();
    if pol.id.is_empty() {
        return Err("策略缺少 ID".to_string());
    }
    if pol.mode.is_empty() {
        pol.mode = v2::PROTECTION_MODE_OBSERVE.to_string();
    }
    if pol.mode != v2::PROTECTION_MODE_OBSERVE && pol.mode != v2::PROTECTION_MODE_ENFORCE {
        return Err("策略模式无效".to_string());
    }
    if pol.protocol.is_empty() {
        pol.protocol = v2::FIREWALL_PROTO_TCP.to_string();
    }
    if pol.protocol != v2::FIREWALL_PROTO_TCP && pol.protocol != v2::FIREWALL_PROTO_UDP {
        return Err("策略只支持 tcp 或 udp".to_string());
    }
    if pol.port.is_empty() {
        return Err("策略需要目标端口".to_string());
    }
    if pol.port != "*" {
        let n: i32 = pol.port.parse().map_err(|_| "端口无效".to_string())?;
        if !(1..=65535).contains(&n) {
            return Err("端口无效".to_string());
        }
    }
    if !pol.bind_addr.trim().is_empty() && v2::normalize_protection_ip(&pol.bind_addr).is_none() {
        return Err("本地地址无效".to_string());
    }
    pol.ban_duration_sec = v2::normalize_protection_ban_sec(pol.ban_duration_sec);
    if pol.request_threshold < 0
        || pol.request_window_sec < 0
        || pol.path_threshold < 0
        || pol.path_window_sec < 0
    {
        return Err("阈值无效".to_string());
    }
    Ok(pol)
}

// ============================================================================
// Pure helpers (1:1 with delivery.go & service.go)
// ============================================================================

pub fn node_supports(client: &Client) -> bool {
    client.remote_protocol == 2
        && client.remote_control_enabled
        && client.service_protection
        && client.service_protection_version >= v2::SERVICE_PROTECTION_VERSION
}

pub fn unavailable_reason(client: &Client) -> &'static str {
    if client.remote_protocol != 2 {
        return "agent_old";
    }
    if !client.remote_control_enabled {
        return "remote_off";
    }
    if !client.service_protection || client.service_protection_version < v2::SERVICE_PROTECTION_VERSION
    {
        return "agent_old";
    }
    ""
}

pub fn needs_protection_apply(row: &ClientProtectionConfig) -> bool {
    if protection_delivery_waiting(row) {
        return false;
    }
    if row.applied_revision < row.revision {
        return true;
    }
    matches!(
        row.delivery_status.as_str(),
        protstore::DELIVERY_FAILED | protstore::DELIVERY_PENDING | ""
    )
}

fn protection_delivery_waiting(row: &ClientProtectionConfig) -> bool {
    let Some(updated) = row.delivery_updated_at else {
        return false;
    };
    let age = Utc::now() - updated;
    match row.delivery_status.as_str() {
        protstore::DELIVERY_SENT | protstore::DELIVERY_QUEUED => {
            age < chrono::Duration::from_std(APPLY_WAIT + APPLY_RETRY_SKEW)
                .unwrap_or_else(|_| chrono::Duration::seconds(70))
        }
        protstore::DELIVERY_FAILED => {
            age < chrono::Duration::from_std(APPLY_WAIT)
                .unwrap_or_else(|_| chrono::Duration::seconds(60))
        }
        _ => false,
    }
}

pub fn needs_group_apply(member: &ProtectionGroupMember, revision: u64) -> bool {
    if group_delivery_waiting(member) {
        return false;
    }
    if member.applied_revision < revision {
        return true;
    }
    matches!(
        member.delivery_status.as_str(),
        protstore::DELIVERY_FAILED | protstore::DELIVERY_PENDING | ""
    )
}

fn group_delivery_waiting(member: &ProtectionGroupMember) -> bool {
    if member.updated_at.timestamp() == 0 && member.updated_at.timestamp_subsec_nanos() == 0 {
        return false;
    }
    let age = Utc::now() - member.updated_at;
    match member.delivery_status.as_str() {
        protstore::DELIVERY_SENT | protstore::DELIVERY_QUEUED => {
            age < chrono::Duration::from_std(APPLY_WAIT + APPLY_RETRY_SKEW)
                .unwrap_or_else(|_| chrono::Duration::seconds(70))
        }
        protstore::DELIVERY_FAILED => {
            age < chrono::Duration::from_std(APPLY_WAIT)
                .unwrap_or_else(|_| chrono::Duration::seconds(60))
        }
        _ => false,
    }
}

pub fn needs_leave_apply(leave: &ProtectionGroupLeave) -> bool {
    !leave_delivery_waiting(leave)
}

fn leave_delivery_waiting(leave: &ProtectionGroupLeave) -> bool {
    let Some(updated) = leave.delivery_updated_at else {
        return false;
    };
    let age = Utc::now() - updated;
    match leave.delivery_status.as_str() {
        protstore::DELIVERY_SENT | protstore::DELIVERY_QUEUED => {
            age < chrono::Duration::from_std(APPLY_WAIT + APPLY_RETRY_SKEW)
                .unwrap_or_else(|_| chrono::Duration::seconds(70))
        }
        protstore::DELIVERY_FAILED => {
            age < chrono::Duration::from_std(APPLY_WAIT)
                .unwrap_or_else(|_| chrono::Duration::seconds(60))
        }
        _ => false,
    }
}

pub fn parse_protection_time(raw: &str) -> Option<DateTime<Utc>> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    DateTime::parse_from_rfc3339(raw)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

pub fn hit_superseded(created: Option<DateTime<Utc>>, reset_at: &str) -> bool {
    let Some(reset) = parse_protection_time(reset_at) else {
        return true;
    };
    let Some(created) = created else {
        return true;
    };
    created <= reset
}

fn empty_group_snapshot(group_id: &str, revision: u64) -> v2::ProtectionGroupSnapshot {
    v2::ProtectionGroupSnapshot {
        group: group_id.to_string(),
        revision,
        bans: Vec::new(),
        revoked: HashMap::new(),
    }
}

fn client_looks_linux(client: &Client, cap: Option<&v2::ProtectionCapability>) -> bool {
    if let Some(cap) = cap {
        return cap.linux;
    }
    let os_name = client.os.to_ascii_lowercase();
    if os_name.is_empty() {
        return false;
    }
    !(os_name.contains("windows") || os_name.contains("darwin") || os_name.contains("macos"))
}

fn find_protection_policy<'a>(
    cfg: &'a v2::ProtectionConfig,
    id: &str,
) -> Option<&'a v2::ProtectionPolicy> {
    let id = id.trim();
    if id.is_empty() {
        return None;
    }
    cfg.policies.iter().find(|p| p.id == id)
}

fn format_rfc3339_nano(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
}

// ============================================================================
// ProtectionService: delivery, ingest, fan-out & views (1:1 with delivery.go & service.go)
// ============================================================================

struct WaitGuard<'a> {
    waiters: &'a Mutex<HashMap<String, oneshot::Sender<v2::ProtectionResultParams>>>,
    request_id: String,
}

impl Drop for WaitGuard<'_> {
    fn drop(&mut self) {
        self.waiters.lock().unwrap().remove(&self.request_id);
    }
}

pub struct ProtectionService {
    db: Arc<DbCore>,
    config: Arc<ConfigStore>,
    clients: Arc<ClientService>,
    metrics: Arc<MetricStoreService>,
    agent_hub: Arc<AgentHub>,
    firewall: Arc<FirewallService>,
    waiters: Mutex<HashMap<String, oneshot::Sender<v2::ProtectionResultParams>>>,
}

impl ProtectionService {
    pub fn new(
        db: Arc<DbCore>,
        config: Arc<ConfigStore>,
        clients: Arc<ClientService>,
        metrics: Arc<MetricStoreService>,
        agent_hub: Arc<AgentHub>,
        firewall: Arc<FirewallService>,
    ) -> Self {
        Self {
            db,
            config,
            clients,
            metrics,
            agent_hub,
            firewall,
            waiters: Mutex::new(HashMap::new()),
        }
    }

    fn new_request_id() -> String {
        let id = random::generate_random_string(16);
        if id.is_empty() {
            Utc::now().format("%H%M%S.%6f").to_string()
        } else {
            id
        }
    }

    fn start_wait(
        &self,
        request_id: &str,
    ) -> (WaitGuard<'_>, oneshot::Receiver<v2::ProtectionResultParams>) {
        let (tx, rx) = oneshot::channel();
        self.waiters
            .lock()
            .unwrap()
            .insert(request_id.to_string(), tx);
        (
            WaitGuard {
                waiters: &self.waiters,
                request_id: request_id.to_string(),
            },
            rx,
        )
    }

    fn is_agent_online(&self, uuid: &str) -> bool {
        self.agent_hub.get_connected_client(uuid).is_some() || self.agent_hub.is_present(uuid)
    }

    pub fn ensure_apply_allowed(&self, uuid: &str) -> Result<(), String> {
        self.firewall.ensure_apply_allowed(uuid)?;
        let Some(client) = self.clients.get_client_by_uuid(uuid)? else {
            return Err("client not found".to_string());
        };
        if !node_supports(&client) {
            return Err("当前 Agent 不支持服务防护，请先升级 Agent".to_string());
        }
        Ok(())
    }

    fn send(&self, uuid: &str, method: &str, params: Value) -> Result<(), String> {
        let blocked = self.metrics.entity_writes_blocked(uuid);
        let mut queued = false;
        let allowed = self.agent_hub.guard_remote_delivery(
            || remote_management_enabled(&self.config),
            || {
                queued = self
                    .agent_hub
                    .dispatch_v2_event(uuid, method, params, blocked);
            },
        );
        if !allowed {
            return Err(ERR_SITE_REMOTE_OFF.to_string());
        }
        if !queued {
            return Err(ERR_QUEUE_FULL.to_string());
        }
        Ok(())
    }

    pub fn complete_result(&self, uuid: &str, result: v2::ProtectionResultParams) {
        if let Some(ref cap) = result.capability {
            let _ = protstore::save_capability(&self.db, uuid, cap);
            if cap.runtime_ready && cap.runtime_enabled {
                let _ = protstore::mark_runtime_wanted(&self.db, uuid, true);
            }
        }
        match result.kind.as_str() {
            v2::PROTECTION_KIND_APPLY_CONFIG => {
                let status = if result.status == v2::PROTECTION_STATUS_OK {
                    protstore::DELIVERY_APPLIED
                } else if result.status == v2::PROTECTION_STATUS_UNSUPPORTED {
                    protstore::DELIVERY_UNSUPPORTED
                } else {
                    protstore::DELIVERY_FAILED
                };
                let _ = protstore::mark_delivery(
                    &self.db,
                    uuid,
                    status,
                    &result.error,
                    result.revision,
                );
                if !result.source_stats.is_empty() {
                    let _ = protstore::save_report(
                        &self.db,
                        uuid,
                        &v2::ProtectionReportParams {
                            source_stats: result.source_stats.clone(),
                            config_rev: result.revision,
                            ..Default::default()
                        },
                    );
                }
            }
            v2::PROTECTION_KIND_UPGRADE => {
                self.finish_upgrade(uuid, &result);
            }
            v2::PROTECTION_KIND_BAN
            | v2::PROTECTION_KIND_UNBAN
            | v2::PROTECTION_KIND_GROUP_SNAPSHOT => {
                if !result.group_id.is_empty() {
                    let status = if result.status == v2::PROTECTION_STATUS_OK {
                        protstore::DELIVERY_APPLIED
                    } else {
                        protstore::DELIVERY_FAILED
                    };
                    let _ = protstore::mark_member(
                        &self.db,
                        &result.group_id,
                        uuid,
                        status,
                        &result.error,
                        result.group_revision,
                    );
                    if result.kind == v2::PROTECTION_KIND_GROUP_SNAPSHOT {
                        if result.status == v2::PROTECTION_STATUS_OK {
                            let _ = protstore::clear_leave(&self.db, &result.group_id, uuid);
                        } else {
                            let _ = protstore::mark_leave(
                                &self.db,
                                &result.group_id,
                                uuid,
                                protstore::DELIVERY_FAILED,
                                &result.error,
                            );
                        }
                    }
                }
            }
            _ => {}
        }
        let tx = self.waiters.lock().unwrap().remove(&result.request_id);
        if let Some(tx) = tx {
            let _ = tx.send(result);
        }
    }

    pub fn complete_report(&self, uuid: &str, report: v2::ProtectionReportParams) {
        if let Some(ref cap) = report.capability {
            let _ = protstore::save_capability(&self.db, uuid, cap);
        }
        let _ = protstore::save_report(&self.db, uuid, &report);
        if !report.error.trim().is_empty() {
            return;
        }
        let cfg_row = protstore::get_config(&self.db, uuid).ok().flatten();
        let cfg = protstore::config_from_row(cfg_row.as_ref());
        if report.config_rev > 0 && cfg.revision > 0 && report.config_rev < cfg.revision {
            return;
        }
        for hit in &report.executions {
            let _ = self.ingest_local_hit(uuid, hit.clone(), &report);
        }
    }

    pub async fn dispatch_precheck(
        &self,
        uuid: &str,
    ) -> Result<(v2::ProtectionResultParams, bool), String> {
        let id = Self::new_request_id();
        let (_guard, rx) = self.start_wait(&id);
        let params = serde_json::to_value(v2::ProtectionRequest { request_id: id })
            .unwrap_or(Value::Null);
        self.send(uuid, v2::METHOD_AGENT_PROTECTION_PRECHECK, params)?;
        match tokio::time::timeout(PRECHECK_WAIT, rx).await {
            Ok(Ok(result)) => Ok((result, true)),
            _ => Ok((v2::ProtectionResultParams::default(), false)),
        }
    }

    pub async fn dispatch_upgrade(
        &self,
        uuid: &str,
        op_id: &str,
    ) -> Result<(v2::ProtectionResultParams, bool), String> {
        let id = Self::new_request_id();
        let (_guard, rx) = self.start_wait(&id);
        let params = serde_json::to_value(v2::ProtectionUpgradeParams {
            request_id: id,
            op_id: op_id.to_string(),
        })
        .unwrap_or(Value::Null);
        self.send(uuid, v2::METHOD_AGENT_PROTECTION_UPGRADE, params)?;
        match tokio::time::timeout(UPGRADE_WAIT, rx).await {
            Ok(Ok(result)) => Ok((result, true)),
            _ => Ok((v2::ProtectionResultParams::default(), false)),
        }
    }

    pub fn dispatch_apply_nowait(&self, uuid: &str, cfg: v2::ProtectionConfig) -> Result<(), String> {
        let id = Self::new_request_id();
        let params = serde_json::to_value(v2::ProtectionApplyConfigParams {
            request_id: id,
            config: cfg,
        })
        .unwrap_or(Value::Null);
        self.send(uuid, v2::METHOD_AGENT_PROTECTION_APPLY_CONFIG, params)
    }

    pub async fn dispatch_preview(
        &self,
        uuid: &str,
        mut params: v2::ProtectionPreviewParams,
    ) -> Result<(v2::ProtectionResultParams, bool), String> {
        let id = Self::new_request_id();
        params.request_id = id.clone();
        let (_guard, rx) = self.start_wait(&id);
        let val = serde_json::to_value(params).unwrap_or(Value::Null);
        self.send(uuid, v2::METHOD_AGENT_PROTECTION_PREVIEW, val)?;
        match tokio::time::timeout(PREVIEW_WAIT, rx).await {
            Ok(Ok(result)) => Ok((result, true)),
            _ => Ok((v2::ProtectionResultParams::default(), false)),
        }
    }

    pub fn dispatch_ban(
        &self,
        uuid: &str,
        reason: v2::ProtectionBanReason,
        observed: u64,
    ) -> Result<(), String> {
        let id = Self::new_request_id();
        let group_id = reason.group_id.clone();
        let params = serde_json::to_value(v2::ProtectionBanParams {
            request_id: id,
            reason,
            observed_revision: observed,
        })
        .unwrap_or(Value::Null);
        match self.send(uuid, v2::METHOD_AGENT_PROTECTION_BAN, params) {
            Err(err) if err == ERR_QUEUE_FULL && !group_id.is_empty() => {
                self.dispatch_group_snapshot_fallback(uuid, &group_id)
            }
            other => other,
        }
    }

    pub fn dispatch_unban(
        &self,
        uuid: &str,
        mut params: v2::ProtectionUnbanParams,
    ) -> Result<(), String> {
        params.request_id = Self::new_request_id();
        let group_id = params.group_id.clone();
        let val = serde_json::to_value(params).unwrap_or(Value::Null);
        match self.send(uuid, v2::METHOD_AGENT_PROTECTION_UNBAN, val) {
            Err(err) if err == ERR_QUEUE_FULL && !group_id.is_empty() => {
                self.dispatch_group_snapshot_fallback(uuid, &group_id)
            }
            other => other,
        }
    }

    pub fn dispatch_group_snapshot(
        &self,
        uuid: &str,
        snap: v2::ProtectionGroupSnapshot,
    ) -> Result<(), String> {
        let id = Self::new_request_id();
        let val = serde_json::to_value(v2::ProtectionGroupSnapshotParams {
            request_id: id,
            snapshot: snap,
        })
        .unwrap_or(Value::Null);
        self.send(uuid, v2::METHOD_AGENT_PROTECTION_GROUP_SNAPSHOT, val)
    }

    fn dispatch_group_snapshot_fallback(&self, uuid: &str, group_id: &str) -> Result<(), String> {
        let Ok(Some(group)) = protstore::get_group(&self.db, group_id) else {
            return Err(ERR_QUEUE_FULL.to_string());
        };
        let Ok(snap) = self.group_snapshot(&group) else {
            return Err(ERR_QUEUE_FULL.to_string());
        };
        self.dispatch_group_snapshot(uuid, snap)
    }

    pub fn sync_on_connect(&self, uuid: &str) {
        self.sync_protection(uuid, true);
    }

    pub fn push_pending(&self, uuid: &str) {
        let uuid = uuid.trim();
        if uuid.is_empty() {
            if !remote_management_enabled(&self.config) {
                return;
            }
            let Ok(uuids) = protstore::due_client_uuids(&self.db) else {
                return;
            };
            for id in uuids {
                if !self.is_agent_online(&id) {
                    continue;
                }
                self.sync_protection(&id, false);
            }
            return;
        }
        self.sync_protection(uuid, false);
    }

    fn sync_protection(&self, uuid: &str, force: bool) {
        let Ok(Some(client)) = self.clients.get_client_by_uuid(uuid) else {
            return;
        };
        if !node_supports(&client) {
            return;
        }
        let Ok(row_opt) = protstore::get_config(&self.db, uuid) else {
            return;
        };
        if let Some(ref row) = row_opt {
            if row.revision > 0 && (force || needs_protection_apply(row)) {
                let cfg = protstore::config_from_row(Some(row));
                if let Err(err) = self.dispatch_apply_nowait(uuid, cfg) {
                    log::warn("protection", &format!("protection sync apply {uuid}: {err}"));
                    let status = if err == ERR_QUEUE_FULL {
                        protstore::DELIVERY_FAILED
                    } else {
                        protstore::DELIVERY_QUEUED
                    };
                    let _ = protstore::mark_delivery(&self.db, uuid, status, &err, 0);
                } else {
                    let _ = protstore::mark_delivery(
                        &self.db,
                        uuid,
                        protstore::DELIVERY_SENT,
                        "",
                        0,
                    );
                }
            }
        }
        if let Ok(leaves) = protstore::list_pending_leaves(&self.db, uuid) {
            for leave in leaves {
                if !force && !needs_leave_apply(&leave) {
                    continue;
                }
                if let Err(err) = self
                    .dispatch_group_snapshot(uuid, empty_group_snapshot(&leave.group_id, leave.revision))
                {
                    log::warn(
                        "protection",
                        &format!("protection sync leave {uuid} {}: {err}", leave.group_id),
                    );
                    self.mark_leave_delivery(&leave.group_id, uuid, &err);
                } else {
                    let _ = protstore::mark_leave(
                        &self.db,
                        &leave.group_id,
                        uuid,
                        protstore::DELIVERY_SENT,
                        "",
                    );
                }
            }
        }
        if let Ok(members) = protstore::list_memberships(&self.db, uuid) {
            for member in members {
                let Ok(Some(group)) = protstore::get_group(&self.db, &member.group_id) else {
                    continue;
                };
                if !force && !needs_group_apply(&member, group.revision) {
                    continue;
                }
                if !group.enabled {
                    if let Err(err) = self
                        .dispatch_group_snapshot(uuid, empty_group_snapshot(&group.id, group.revision))
                    {
                        log::warn(
                            "protection",
                            &format!(
                                "protection sync disabled group {uuid} {}: {err}",
                                group.id
                            ),
                        );
                        self.mark_group_delivery(&group.id, uuid, &err);
                    } else {
                        let _ = protstore::mark_member(
                            &self.db,
                            &group.id,
                            uuid,
                            protstore::DELIVERY_SENT,
                            "",
                            0,
                        );
                    }
                    continue;
                }
                let Ok(snap) = self.group_snapshot(&group) else {
                    continue;
                };
                if let Err(err) = self.dispatch_group_snapshot(uuid, snap) {
                    log::warn(
                        "protection",
                        &format!("protection sync group {uuid} {}: {err}", group.id),
                    );
                    self.mark_group_delivery(&group.id, uuid, &err);
                } else {
                    let _ = protstore::mark_member(
                        &self.db,
                        &group.id,
                        uuid,
                        protstore::DELIVERY_SENT,
                        "",
                        0,
                    );
                }
            }
        }
    }

    fn mark_group_delivery(&self, group_id: &str, uuid: &str, err: &str) {
        let status = if err == ERR_QUEUE_FULL {
            protstore::DELIVERY_FAILED
        } else {
            protstore::DELIVERY_QUEUED
        };
        let _ = protstore::mark_member(&self.db, group_id, uuid, status, err, 0);
    }

    fn mark_leave_delivery(&self, group_id: &str, uuid: &str, err: &str) {
        let status = if err == ERR_QUEUE_FULL {
            protstore::DELIVERY_FAILED
        } else {
            protstore::DELIVERY_QUEUED
        };
        let _ = protstore::mark_leave(&self.db, group_id, uuid, status, err);
    }

    fn finish_upgrade(&self, uuid: &str, result: &v2::ProtectionResultParams) {
        let mut op = protstore::active_upgrade_op(&self.db, uuid).ok().flatten();
        if op.is_none() && !result.op_id.is_empty() {
            op = protstore::latest_upgrade_op(&self.db, uuid).ok().flatten();
        }
        let Some(mut op) = op else {
            return;
        };
        let now = Utc::now();
        op.phase = result.phase.clone();
        op.result = result.status.clone();
        op.error = result.error.clone();
        if result.phase == v2::PROTECTION_UPGRADE_PHASE_READY
            || result.phase == v2::PROTECTION_UPGRADE_PHASE_FAILED
            || result.status != v2::PROTECTION_STATUS_OK
        {
            op.finished_at = Some(now);
        }
        let _ = protstore::save_upgrade_op(&self.db, &op);
    }

    fn ingest_local_hit(
        &self,
        uuid: &str,
        mut hit: v2::ProtectionBanReason,
        report: &v2::ProtectionReportParams,
    ) -> Result<(), String> {
        let Some(ip) = v2::normalize_protection_ip(&hit.ip) else {
            return Ok(());
        };
        hit.ip = ip.clone();
        hit.source_node = uuid.to_string();
        let Some(exp) = parse_protection_time(&hit.expires_at) else {
            return Ok(());
        };
        if exp <= Utc::now() {
            return Ok(());
        }
        let created = parse_protection_time(&hit.created_at).unwrap_or_else(Utc::now);
        let ban_id = if hit.ban_id.is_empty() {
            hit.event_id.clone()
        } else {
            hit.ban_id.clone()
        };
        let mut row = ProtectionBan {
            ban_id,
            event_id: hit.event_id.clone(),
            ip: ip.clone(),
            source_node: uuid.to_string(),
            policy_id: hit.policy_id.clone(),
            reason_type: hit.reason_type.clone(),
            created_at: created,
            expires_at: exp,
            group_id: hit.group_id.clone(),
            status: v2::PROTECTION_BAN_ACTIVE.to_string(),
            revoked_revision: 0,
        };
        let cfg_row = protstore::get_config(&self.db, uuid).ok().flatten();
        let cfg = protstore::config_from_row(cfg_row.as_ref());
        let policy = find_protection_policy(&cfg, &hit.policy_id);
        if !hit.group_id.is_empty()
            && policy.map_or(true, |p| p.group_id != hit.group_id)
        {
            row.group_id.clear();
            hit.group_id.clear();
        }
        if !hit.group_id.is_empty() && !protstore::is_member(&self.db, &hit.group_id, uuid) {
            row.group_id.clear();
            hit.group_id.clear();
        }
        if !hit.group_id.is_empty() {
            let group_ok = protstore::get_group(&self.db, &hit.group_id)
                .ok()
                .flatten()
                .map_or(false, |g| g.enabled);
            if !group_ok {
                row.group_id.clear();
                hit.group_id.clear();
            }
        }
        let inserted = protstore::upsert_ban(&self.db, row)?;
        if !inserted {
            return Ok(());
        }
        if !self.hit_eligible_for_fanout(uuid, &hit, &cfg, policy, &ip, report) {
            return Ok(());
        }
        self.fanout_shared_ban(uuid, &hit)
    }

    fn hit_eligible_for_fanout(
        &self,
        uuid: &str,
        hit: &v2::ProtectionBanReason,
        cfg: &v2::ProtectionConfig,
        policy: Option<&v2::ProtectionPolicy>,
        ip: &str,
        report: &v2::ProtectionReportParams,
    ) -> bool {
        let Some(policy) = policy else {
            return false;
        };
        if hit.group_id.is_empty() {
            return false;
        }
        if report.config_rev > 0 && cfg.revision > 0 && report.config_rev < cfg.revision {
            return false;
        }
        if let Ok(revokes) = protstore::list_revokes(&self.db, &hit.group_id) {
            if let Some(rev) = revokes.get(ip) {
                if hit_superseded(parse_protection_time(&hit.created_at), &rev.reset_at) {
                    return false;
                }
            }
        }
        if !cfg.enabled || !policy.enabled || policy.mode != v2::PROTECTION_MODE_ENFORCE {
            return false;
        }
        if policy.group_id != hit.group_id {
            return false;
        }
        if cfg.whitelist.iter().any(|item| item == ip) {
            return false;
        }
        let Ok(Some(client)) = self.clients.get_client_by_uuid(uuid) else {
            return false;
        };
        node_supports(&client)
    }

    // ---- Service layer (1:1 with web/protection/service.go) ----

    pub fn view(&self, client: &Client) -> Result<Map<String, Value>, String> {
        let row = protstore::ensure_config(&self.db, &client.uuid)?;
        let cfg = protstore::config_from_row(Some(&row));
        let cap = protstore::capability_from_row(Some(&row));
        let op = protstore::latest_upgrade_op(&self.db, &client.uuid).ok().flatten();
        let bans = protstore::list_recent_bans(&self.db, &client.uuid, 0).unwrap_or_default();
        let groups = protstore::list_groups(&self.db).unwrap_or_default();
        let memberships = protstore::list_memberships(&self.db, &client.uuid).unwrap_or_default();
        let member_map: HashMap<String, ProtectionGroupMember> = memberships
            .into_iter()
            .map(|m| (m.group_id.clone(), m))
            .collect();

        let mut group_views = Vec::with_capacity(groups.len());
        for group in groups {
            let mut item = Map::new();
            item.insert("id".to_string(), Value::String(group.id.clone()));
            item.insert("name".to_string(), Value::String(group.name));
            item.insert("enabled".to_string(), Value::Bool(group.enabled));
            item.insert("revision".to_string(), json!(group.revision));
            if let Some(m) = member_map.get(&group.id) {
                item.insert("member".to_string(), Value::Bool(true));
                item.insert("applied_revision".to_string(), json!(m.applied_revision));
                item.insert("delivery_status".to_string(), Value::String(m.delivery_status.clone()));
                item.insert("delivery_error".to_string(), Value::String(m.delivery_error.clone()));
            }
            let members = protstore::list_members(&self.db, &group.id).unwrap_or_default();
            item.insert("members".to_string(), Value::Array(self.member_views(&members)));
            group_views.push(Value::Object(item));
        }

        let mut out = Map::new();
        out.insert("uuid".to_string(), Value::String(client.uuid.clone()));
        out.insert("name".to_string(), Value::String(client.name.clone()));
        out.insert(
            "config".to_string(),
            serde_json::to_value(cfg).unwrap_or(Value::Null),
        );
        out.insert(
            "delivery_status".to_string(),
            Value::String(row.delivery_status.clone()),
        );
        out.insert(
            "delivery_error".to_string(),
            Value::String(row.delivery_error.clone()),
        );
        out.insert("applied_revision".to_string(), json!(row.applied_revision));
        out.insert(
            "capability".to_string(),
            serde_json::to_value(&cap).unwrap_or(Value::Null),
        );
        out.insert("supported".to_string(), Value::Bool(node_supports(client)));
        out.insert(
            "unavailable".to_string(),
            Value::String(unavailable_reason(client).to_string()),
        );
        out.insert(
            "linux".to_string(),
            Value::Bool(client_looks_linux(client, cap.as_ref())),
        );
        out.insert("bans".to_string(), Value::Array(ban_views(&bans)));
        out.insert("groups".to_string(), Value::Array(group_views));
        out.insert("scope_note".to_string(), Value::String(SCOPE_NOTE.to_string()));

        if let Some(report) = protstore::report_from_row(Some(&row)) {
            if !report.source_stats.is_empty() {
                out.insert(
                    "source_stats".to_string(),
                    serde_json::to_value(report.source_stats).unwrap_or(Value::Null),
                );
            }
            if !report.hits.is_empty() {
                out.insert(
                    "observe_hits".to_string(),
                    serde_json::to_value(report.hits).unwrap_or(Value::Null),
                );
            }
            if !report.nflog.is_empty() {
                out.insert(
                    "nflog".to_string(),
                    serde_json::to_value(report.nflog).unwrap_or(Value::Null),
                );
            }
        }
        if let Some(op) = op {
            out.insert(
                "upgrade".to_string(),
                serde_json::to_value(op).unwrap_or(Value::Null),
            );
        }
        Ok(out)
    }

    pub fn save_config(
        &self,
        uuid: &str,
        cfg: v2::ProtectionConfig,
    ) -> Result<ClientProtectionConfig, String> {
        let mut normalized = normalize_config(cfg)?;
        if !normalized.enabled {
            normalized.runtime_enabled = false;
        }
        let row = protstore::save_config(&self.db, uuid, &normalized)?;
        normalized.revision = row.revision;
        let _ = protstore::revoke_whitelisted(&self.db, uuid, &normalized.whitelist);
        self.unban_whitelisted(uuid, &normalized.whitelist);

        match self.dispatch_apply_nowait(uuid, normalized) {
            Err(err) => {
                let _ = protstore::mark_delivery(&self.db, uuid, protstore::DELIVERY_QUEUED, "", 0);
                if err == ERR_QUEUE_FULL {
                    let _ = protstore::mark_delivery(
                        &self.db,
                        uuid,
                        protstore::DELIVERY_FAILED,
                        &err,
                        0,
                    );
                    return Err(err);
                }
            }
            Ok(()) if !self.is_agent_online(uuid) => {
                let _ = protstore::mark_delivery(&self.db, uuid, protstore::DELIVERY_QUEUED, "", 0);
            }
            Ok(()) => {
                let _ = protstore::mark_delivery(&self.db, uuid, protstore::DELIVERY_SENT, "", 0);
            }
        }
        Ok(row)
    }

    pub async fn start_upgrade(
        &self,
        uuid: &str,
    ) -> Result<(ProtectionUpgradeOp, v2::ProtectionResultParams, bool), String> {
        if let Some(_active) = protstore::active_upgrade_op(&self.db, uuid)? {
            return Err("该节点已有进行中的防护升级".to_string());
        }
        let now = Utc::now();
        let mut op = ProtectionUpgradeOp {
            id: random::generate_random_string(16),
            client: uuid.to_string(),
            phase: v2::PROTECTION_UPGRADE_PHASE_PRECHECK.to_string(),
            started_at: now,
            finished_at: None,
            result: String::new(),
            error: String::new(),
            request_id: String::new(),
        };
        protstore::save_upgrade_op(&self.db, &op)?;
        match self.dispatch_upgrade(uuid, &op.id).await {
            Err(err) => {
                op.phase = v2::PROTECTION_UPGRADE_PHASE_FAILED.to_string();
                op.result = v2::PROTECTION_STATUS_ERROR.to_string();
                op.error = err.clone();
                op.finished_at = Some(now);
                let _ = protstore::save_upgrade_op(&self.db, &op);
                Err(err)
            }
            Ok((result, got)) => {
                if got {
                    self.finish_upgrade(uuid, &result);
                    if let Ok(Some(latest)) = protstore::latest_upgrade_op(&self.db, uuid) {
                        op = latest;
                    }
                } else {
                    op.phase = v2::PROTECTION_UPGRADE_PHASE_INSTALL.to_string();
                    let _ = protstore::save_upgrade_op(&self.db, &op);
                }
                Ok((op, result, got))
            }
        }
    }

    pub fn create_group(
        &self,
        name: &str,
        member_uuids: &[String],
    ) -> Result<ProtectionGroup, String> {
        let name = name.trim();
        if name.is_empty() {
            return Err("请填写联动组名称".to_string());
        }
        let ready = self.filter_ready_members(member_uuids)?;
        let now = Utc::now();
        let mut row = ProtectionGroup {
            id: random::generate_random_string(16),
            name: name.to_string(),
            enabled: true,
            revision: 1,
            created_at: now,
            updated_at: now,
        };
        protstore::save_group(&self.db, &mut row)?;
        protstore::replace_members(&self.db, &row.id, &ready)?;
        Ok(row)
    }

    pub fn update_group(
        &self,
        id: &str,
        name: &str,
        enabled: bool,
        member_uuids: &[String],
    ) -> Result<ProtectionGroup, String> {
        let Some(existing) = protstore::get_group(&self.db, id)? else {
            return Err("联动组不存在".to_string());
        };
        let next_name = if name.trim().is_empty() {
            existing.name
        } else {
            name.trim().to_string()
        };
        let ready = self.filter_ready_members(member_uuids)?;
        let prev = protstore::list_members(&self.db, id).unwrap_or_default();
        let prev_set: HashSet<String> = prev.into_iter().map(|m| m.client).collect();
        protstore::replace_members(&self.db, id, &ready)?;
        let row = protstore::update_group_and_bump(&self.db, id, &next_name, enabled)?;
        let rev = row.revision;
        let ready_set: HashSet<&str> = ready.iter().map(String::as_str).collect();
        let empty = empty_group_snapshot(id, rev);
        for uuid in prev_set {
            if !ready_set.contains(uuid.as_str()) {
                let _ = protstore::record_leave(&self.db, id, &uuid, rev);
                let _ = self.dispatch_group_snapshot(&uuid, empty.clone());
            }
        }
        if !row.enabled {
            for uuid in &ready {
                let _ = self.dispatch_group_snapshot(uuid, empty.clone());
            }
            return Ok(row);
        }
        if let Ok(snap) = self.group_snapshot(&row) {
            for uuid in &ready {
                let _ = self.dispatch_group_snapshot(uuid, snap.clone());
            }
        }
        Ok(row)
    }

    pub fn unban(&self, uuid: &str, ip: &str, group_id: &str, _local: bool) -> Result<(), String> {
        let Some(norm) = v2::normalize_protection_ip(ip) else {
            return Err("无效 IP".to_string());
        };
        let now = Utc::now();
        let reset_at = format_rfc3339_nano(now);
        if !group_id.is_empty() {
            let rev = protstore::revoke_group_ip(&self.db, group_id, &norm, now)?;
            let members = protstore::list_members(&self.db, group_id)?;
            let origins = protstore::local_auto_source_nodes(&self.db, group_id, &norm);
            for member in members {
                let item = v2::ProtectionUnbanParams {
                    request_id: String::new(),
                    ip: norm.clone(),
                    group_id: group_id.to_string(),
                    revision: rev,
                    reset_at: reset_at.clone(),
                    local: origins.contains(&member.client),
                };
                let _ = self.dispatch_unban(&member.client, item);
            }
            return Ok(());
        }
        let n = protstore::revoke_local_ip(&self.db, uuid, &norm)?;
        if n == 0 && protstore::has_grouped_ban(&self.db, uuid, &norm) {
            return Err("该记录属于联动组，请使用组内解除".to_string());
        }
        self.dispatch_unban(
            uuid,
            v2::ProtectionUnbanParams {
                request_id: String::new(),
                ip: norm,
                group_id: String::new(),
                revision: 0,
                reset_at,
                local: true,
            },
        )
    }

    fn filter_ready_members(&self, uuids: &[String]) -> Result<Vec<String>, String> {
        let mut ready = Vec::new();
        for raw in uuids {
            let uuid = raw.trim();
            if uuid.is_empty() {
                continue;
            }
            let Some(client) = self
                .clients
                .get_client_by_uuid(uuid)
                .map_err(|_| "节点不存在".to_string())?
            else {
                return Err("节点不存在".to_string());
            };
            if !node_supports(&client) {
                continue;
            }
            let row = protstore::get_config(&self.db, uuid).ok().flatten();
            let cap = protstore::capability_from_row(row.as_ref());
            if !client_looks_linux(&client, cap.as_ref()) {
                continue;
            }
            if !cap.as_ref().map_or(false, |c| c.runtime_ready) {
                continue;
            }
            ready.push(uuid.to_string());
        }
        Ok(ready)
    }

    fn member_views(&self, members: &[ProtectionGroupMember]) -> Vec<Value> {
        let mut out = Vec::with_capacity(members.len());
        for member in members {
            let mut item = Map::new();
            item.insert("uuid".to_string(), Value::String(member.client.clone()));
            item.insert(
                "applied_revision".to_string(),
                json!(member.applied_revision),
            );
            item.insert(
                "delivery_status".to_string(),
                Value::String(member.delivery_status.clone()),
            );
            item.insert(
                "delivery_error".to_string(),
                Value::String(member.delivery_error.clone()),
            );
            item.insert("ready".to_string(), Value::Bool(false));
            if let Ok(Some(client)) = self.clients.get_client_by_uuid(&member.client) {
                item.insert("name".to_string(), Value::String(client.name.clone()));
                item.insert(
                    "online".to_string(),
                    Value::Bool(self.is_agent_online(&client.uuid)),
                );
                item.insert("supported".to_string(), Value::Bool(node_supports(&client)));
                let row = protstore::get_config(&self.db, &client.uuid).ok().flatten();
                if let Some(cap) = protstore::capability_from_row(row.as_ref()) {
                    item.insert("ready".to_string(), Value::Bool(cap.runtime_ready));
                    item.insert(
                        "capability".to_string(),
                        serde_json::to_value(cap).unwrap_or(Value::Null),
                    );
                }
            }
            out.push(Value::Object(item));
        }
        out
    }

    fn unban_whitelisted(&self, uuid: &str, ips: &[String]) {
        if ips.is_empty() {
            return;
        }
        let now = Utc::now();
        let reset_at = format_rfc3339_nano(now);
        let memberships = protstore::list_memberships(&self.db, uuid).unwrap_or_default();
        for ip in ips {
            let _ = self.dispatch_unban(
                uuid,
                v2::ProtectionUnbanParams {
                    request_id: String::new(),
                    ip: ip.clone(),
                    group_id: String::new(),
                    revision: 0,
                    reset_at: reset_at.clone(),
                    local: true,
                },
            );
            let mut seen = HashSet::new();
            for member in &memberships {
                if !seen.insert(member.group_id.clone()) {
                    continue;
                }
                let _ = self.unban(uuid, ip, &member.group_id, true);
            }
        }
    }

    fn group_snapshot(&self, group: &ProtectionGroup) -> Result<v2::ProtectionGroupSnapshot, String> {
        let (revision, bans, revoked) = protstore::load_group_snapshot(&self.db, &group.id)?;
        let ban_reasons: Vec<v2::ProtectionBanReason> = bans
            .into_iter()
            .map(|ban| v2::ProtectionBanReason {
                ban_id: ban.ban_id,
                event_id: ban.event_id,
                ip: ban.ip,
                source_node: ban.source_node,
                policy_id: ban.policy_id,
                reason_type: v2::PROTECTION_REASON_SHARED.to_string(),
                created_at: format_rfc3339_nano(ban.created_at),
                expires_at: format_rfc3339_nano(ban.expires_at),
                group_id: ban.group_id,
                status: ban.status,
                observed_revision: 0,
            })
            .collect();
        Ok(v2::ProtectionGroupSnapshot {
            group: group.id.clone(),
            revision,
            bans: ban_reasons,
            revoked,
        })
    }

    fn fanout_shared_ban(
        &self,
        source: &str,
        hit: &v2::ProtectionBanReason,
    ) -> Result<(), String> {
        if hit.group_id.is_empty() {
            return Ok(());
        }
        let created = parse_protection_time(&hit.created_at);
        let (rev, ok) = protstore::claim_shared_fanout(
            &self.db,
            &hit.group_id,
            source,
            &hit.ip,
            &hit.event_id,
            created,
        )?;
        if !ok {
            return Ok(());
        }
        let members = protstore::list_members(&self.db, &hit.group_id)?;
        let mut shared = hit.clone();
        shared.reason_type = v2::PROTECTION_REASON_SHARED.to_string();
        shared.source_node = source.to_string();
        for member in members {
            if member.client == source {
                continue;
            }
            let supported = self
                .clients
                .get_client_by_uuid(&member.client)
                .ok()
                .flatten()
                .map(|c| node_supports(&c))
                .unwrap_or(false);
            if !supported {
                let _ = protstore::mark_member(
                    &self.db,
                    &hit.group_id,
                    &member.client,
                    protstore::DELIVERY_UNSUPPORTED,
                    "节点未就绪",
                    0,
                );
                continue;
            }
            if let Err(err) = self.dispatch_ban(&member.client, shared.clone(), rev) {
                let _ = protstore::mark_member(
                    &self.db,
                    &hit.group_id,
                    &member.client,
                    protstore::DELIVERY_FAILED,
                    &err,
                    0,
                );
                continue;
            }
            let _ = protstore::mark_member(
                &self.db,
                &hit.group_id,
                &member.client,
                protstore::DELIVERY_SENT,
                "",
                0,
            );
        }
        Ok(())
    }
}

fn ban_views(rows: &[ProtectionBan]) -> Vec<Value> {
    rows.iter()
        .map(|row| {
            json!({
                "ban_id": row.ban_id,
                "event_id": row.event_id,
                "ip": row.ip,
                "source_node": row.source_node,
                "policy_id": row.policy_id,
                "reason_type": row.reason_type,
                "created_at": row.created_at,
                "expires_at": row.expires_at,
                "group_id": row.group_id,
                "status": row.status,
                "scope": "all inbound",
            })
        })
        .collect()
}
