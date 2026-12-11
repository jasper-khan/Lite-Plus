use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use ipnet::IpNet;
use tokio::sync::oneshot;

use crate::database::clients::ClientService;
use crate::database::config::ConfigStore;
use crate::database::dbcore::DbCore;
use crate::database::firewall as fwstore;
use crate::database::metricstore::MetricStoreService;
use crate::database::models::{Client, ClientFirewallIntent};
use crate::protocol::v2;
use crate::utils::{log, random};
use crate::web::agent::AgentHub;
use crate::web::remote::{agent_remote_allowed, remote_management_enabled};

pub const MAX_RULES: usize = 200;
pub const MAX_COMMENT: usize = 120;
pub const DEFAULT_PRIO: i32 = 100;
pub const MIN_PRIORITY: i32 = 1;
pub const MAX_PRIORITY: i32 = 9999;

pub const ERR_TOO_MANY_RULES: &str = "firewall rule limit exceeded";
pub const ERR_INVALID_RULE: &str = "invalid firewall rule";
pub const ERR_DUPLICATE_RULE: &str = "firewall rule already exists";
pub const ERR_INVALID_STACK: &str = "firewall stack must be v4 or v6";
pub const ERR_STACK_SOURCE: &str = "source CIDR does not match the rule stack";
pub const ERR_DEFAULT_DENY_CONFLICT: &str = "default deny conflicts with ufw or firewalld";
pub const ERR_DEFAULT_DENY_NEED_SCAN: &str = "请先扫描主机规则后再打开入站默认拒绝";
pub const ERR_INBOUND_STACK_MISSING_V4: &str = "host has no IPv4";
pub const ERR_INBOUND_STACK_MISSING_V6: &str = "host has no IPv6";
pub const ERR_QUEUE_FULL: &str = "远程事件队列已满，请稍后重试";

pub const ERR_SITE_REMOTE_OFF: &str = "站点未启用远程管理";
pub const ERR_AGENT_TOO_OLD: &str = "Agent 版本过旧，请升级";
pub const ERR_AGENT_REMOTE_OFF: &str = "节点未启用远程控制";
pub const ERR_FIREWALL_UNSUPPORTED: &str = "当前 Agent 不支持防火墙，请升级";

pub const SNAPSHOT_WAIT: Duration = Duration::from_secs(20);
pub const APPLY_WAIT: Duration = Duration::from_secs(60);
pub const INSTALL_WAIT: Duration = Duration::from_secs(4 * 60);
pub const APPLY_RETRY_SKEW: Duration = Duration::from_secs(15);

// ============================================================================
// Validation & normalization (1:1 with web/firewall/validate.go)
// ============================================================================

pub fn normalize_intent(mut intent: v2::FirewallIntent) -> Result<v2::FirewallIntent, String> {
    let mut rules = Vec::with_capacity(intent.rules.len());
    let mut seen = HashSet::with_capacity(intent.rules.len());
    for rule in intent.rules {
        if rule.origin.trim().eq_ignore_ascii_case(v2::FIREWALL_ORIGIN_KEEP) {
            continue;
        }
        for expanded in expand_protocols(rule) {
            let mut normalized = normalize_rule(expanded)?;
            if seen.contains(&normalized.id) {
                normalized.id = new_rule_id();
            }
            seen.insert(normalized.id.clone());
            rules.push(normalized);
        }
    }
    let mut ident = HashSet::with_capacity(rules.len());
    for rule in &rules {
        let key = rule_identity_key(rule);
        if !ident.insert(key) {
            return Err(ERR_DUPLICATE_RULE.to_string());
        }
    }
    if rules.len() > MAX_RULES {
        return Err(ERR_TOO_MANY_RULES.to_string());
    }
    intent.ssh_port = normalize_ssh_port(&intent.ssh_port)?;
    intent.omit_keep = normalize_omit_keep(&intent.omit_keep);
    sort_intent_rules(&mut rules);
    intent.rules = rules;
    v2::unify_paired_policy(&mut intent);
    Ok(intent)
}

fn sort_intent_rules(rules: &mut [v2::FirewallRule]) {
    rules.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.id.cmp(&b.id))
    });
}

pub fn rule_identity_key(rule: &v2::FirewallRule) -> String {
    format!(
        "{}\x00{}\x00{}\x00{}",
        rule.protocol.trim().to_ascii_lowercase(),
        rule.port.trim(),
        rule.source.trim(),
        rule.stack.trim()
    )
}

pub fn upsert_rule_by_identity(
    mut rules: Vec<v2::FirewallRule>,
    mut rule: v2::FirewallRule,
) -> Vec<v2::FirewallRule> {
    let key = rule_identity_key(&rule);
    for existing in &mut rules {
        if rule_identity_key(existing) != key {
            continue;
        }
        rule.id = existing.id.clone();
        if existing.priority > 0 {
            rule.priority = existing.priority;
        }
        *existing = rule;
        return rules;
    }
    rules.push(rule);
    rules
}

pub fn expand_protocols(rule: v2::FirewallRule) -> Vec<v2::FirewallRule> {
    match rule.protocol.trim().to_ascii_lowercase().as_str() {
        v2::FIREWALL_PROTO_BOTH | "tcpudp" | "tcp/udp" | "tcp+udp" => {
            let mut tcp = rule.clone();
            tcp.protocol = v2::FIREWALL_PROTO_TCP.to_string();
            tcp.id = rule.id.trim().to_string();
            let mut udp = rule;
            udp.protocol = v2::FIREWALL_PROTO_UDP.to_string();
            udp.id.clear();
            vec![tcp, udp]
        }
        _ => vec![rule],
    }
}

pub fn normalize_omit_keep(raw: &[String]) -> Vec<String> {
    let mut seen = HashSet::with_capacity(raw.len());
    let mut out = Vec::with_capacity(raw.len().min(16));
    for item in raw {
        let key = item.trim().to_ascii_lowercase();
        if key.is_empty() || key.len() > 40 {
            continue;
        }
        if !seen.insert(key.clone()) {
            continue;
        }
        out.push(key);
        if out.len() >= 16 {
            break;
        }
    }
    out
}

pub fn keep_omit_key(rule: &v2::FirewallRule) -> String {
    rule.comment.trim().to_ascii_lowercase()
}

pub fn drop_omitted_keep(keep: Vec<v2::FirewallRule>, omit: &[String]) -> Vec<v2::FirewallRule> {
    let omit = normalize_omit_keep(omit);
    if omit.is_empty() {
        return keep;
    }
    let skip: HashSet<String> = omit.into_iter().collect();
    keep.into_iter()
        .filter(|rule| !skip.contains(&keep_omit_key(rule)))
        .collect()
}

pub fn normalize_ssh_port(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(String::new());
    }
    let port = parse_port(raw).map_err(|_| format!("{ERR_INVALID_RULE}: ssh port"))?;
    Ok(port.to_string())
}

fn is_valid_rule_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 64 {
        return false;
    }
    id.bytes().all(|ch| {
        ch.is_ascii_alphanumeric() || matches!(ch, b'.' | b'_' | b':' | b'-')
    })
}

pub fn normalize_rule(rule: v2::FirewallRule) -> Result<v2::FirewallRule, String> {
    let id_trimmed = rule.id.trim();
    let id = if id_trimmed.is_empty() {
        new_rule_id()
    } else if !is_valid_rule_id(id_trimmed) {
        return Err(format!("{ERR_INVALID_RULE}: id"));
    } else {
        id_trimmed.to_string()
    };

    let action = rule.action.trim().to_ascii_lowercase();
    if action != v2::FIREWALL_ACTION_ALLOW && action != v2::FIREWALL_ACTION_DENY {
        return Err(format!("{ERR_INVALID_RULE}: action"));
    }
    let protocol = rule.protocol.trim().to_ascii_lowercase();
    if protocol != v2::FIREWALL_PROTO_TCP && protocol != v2::FIREWALL_PROTO_UDP {
        return Err(format!("{ERR_INVALID_RULE}: protocol"));
    }
    let stack = normalize_stack(&rule.stack);
    if stack.is_empty() {
        return Err(ERR_INVALID_STACK.to_string());
    }
    let port = normalize_port(&rule.port)?;
    let source = normalize_source(&rule.source, stack)?;
    let comment = rule.comment.trim().to_string();
    if comment.chars().count() > MAX_COMMENT {
        return Err(format!("{ERR_INVALID_RULE}: comment"));
    }
    let origin = match rule.origin.trim().to_ascii_lowercase().as_str() {
        "" => v2::FIREWALL_ORIGIN_WEB.to_string(),
        v2::FIREWALL_ORIGIN_WEB
        | v2::FIREWALL_ORIGIN_IMPORTED
        | v2::FIREWALL_ORIGIN_INBOUND
        | v2::FIREWALL_ORIGIN_FILE
        | v2::FIREWALL_ORIGIN_HOST
        | v2::FIREWALL_ORIGIN_KEEP => rule.origin.trim().to_ascii_lowercase(),
        _ => v2::FIREWALL_ORIGIN_WEB.to_string(),
    };
    let priority = if rule.priority == 0 {
        DEFAULT_PRIO
    } else {
        rule.priority
    };
    if !(MIN_PRIORITY..=MAX_PRIORITY).contains(&priority) {
        return Err(format!("{ERR_INVALID_RULE}: priority"));
    }
    Ok(v2::FirewallRule {
        id,
        enabled: rule.enabled,
        action,
        protocol,
        port,
        source,
        stack: stack.to_string(),
        comment,
        origin,
        priority,
        inbound_id: rule.inbound_id.trim().to_string(),
        host_key: rule.host_key.trim().to_string(),
    })
}

pub fn stacks_for_inbound(stack: &str) -> Vec<&'static str> {
    match stack.trim().to_ascii_lowercase().as_str() {
        "ipv6" | "v6" | "ip6" | "6" => vec![v2::FIREWALL_STACK_V6],
        "dual" | "both" => vec![v2::FIREWALL_STACK_V4, v2::FIREWALL_STACK_V6],
        _ => vec![v2::FIREWALL_STACK_V4],
    }
}

fn is_usable_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let link_local_mcast = o[0] == 224 && o[1] == 0 && o[2] == 0;
    !(ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() || link_local_mcast)
}

fn is_usable_v6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    let link_local_unicast = (segs[0] & 0xffc0) == 0xfe80;
    let link_local_mcast = (segs[0] & 0xff0f) == 0xff02;
    !(ip.is_loopback() || ip.is_unspecified() || link_local_unicast || link_local_mcast)
}

fn usable_reported_ip(raw: &str) -> Option<IpAddr> {
    let parsed: IpAddr = raw.trim().parse().ok()?;
    match parsed {
        IpAddr::V4(v4) => is_usable_v4(v4).then_some(IpAddr::V4(v4)),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                is_usable_v4(v4).then_some(IpAddr::V4(v4))
            } else {
                is_usable_v6(v6).then_some(IpAddr::V6(v6))
            }
        }
    }
}

pub fn reported_stacks(ipv4: &str, ipv6: &str) -> (bool, bool) {
    let mut v4 = false;
    let mut v6 = false;
    for raw in [ipv4, ipv6] {
        let Some(ip) = usable_reported_ip(raw) else {
            continue;
        };
        match ip {
            IpAddr::V4(_) => v4 = true,
            IpAddr::V6(_) => v6 = true,
        }
    }
    (v4, v6)
}

pub fn check_inbound_host_stack(inbound_stack: &str, ipv4: &str, ipv6: &str) -> Result<(), String> {
    let (have4, have6) = reported_stacks(ipv4, ipv6);
    for stack in stacks_for_inbound(inbound_stack) {
        if stack == v2::FIREWALL_STACK_V4 && !have4 {
            return Err(ERR_INBOUND_STACK_MISSING_V4.to_string());
        }
        if stack == v2::FIREWALL_STACK_V6 && !have6 {
            return Err(ERR_INBOUND_STACK_MISSING_V6.to_string());
        }
    }
    Ok(())
}

pub fn protocol_for_inbound(protocol: &str, transport: &str) -> &'static str {
    let p = protocol.trim().to_ascii_lowercase();
    let t = transport.trim().to_ascii_lowercase();
    if t == "quic" || p.contains("hysteria") || p == "tuic" {
        return v2::FIREWALL_PROTO_UDP;
    }
    if p == "shadowsocks" {
        let norm = t.replace(' ', "").replace('/', ",");
        return match norm.as_str() {
            "udp" => v2::FIREWALL_PROTO_UDP,
            "tcp" => v2::FIREWALL_PROTO_TCP,
            _ => v2::FIREWALL_PROTO_BOTH,
        };
    }
    v2::FIREWALL_PROTO_TCP
}

pub fn inbound_comment(name: &str, protocol: &str, proto: &str, stack: &str, port: i32) -> String {
    let name = name.trim();
    let name = if name.is_empty() { "inbound" } else { name };
    let proto = if proto.is_empty() {
        protocol_for_inbound(protocol, "")
    } else {
        proto
    };
    format!("入站 {name} · {} · {port}/{proto} · {stack}", protocol.trim())
}

fn new_rule_id() -> String {
    let id = random::generate_random_string(16);
    if id.is_empty() {
        "fw4".to_string()
    } else {
        id
    }
}

fn normalize_stack(stack: &str) -> &'static str {
    match stack.trim().to_ascii_lowercase().as_str() {
        v2::FIREWALL_STACK_V4 | "ipv4" | "4" | "ip4" => v2::FIREWALL_STACK_V4,
        v2::FIREWALL_STACK_V6 | "ipv6" | "6" | "ip6" => v2::FIREWALL_STACK_V6,
        _ => "",
    }
}

fn normalize_port(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    if raw == "*" || raw.eq_ignore_ascii_case("any") {
        return Ok("*".to_string());
    }
    if raw.is_empty() || raw.contains(',') {
        return Err(format!("{ERR_INVALID_RULE}: port"));
    }
    if let Some((from, to)) = raw.split_once('-') {
        let start = parse_port(from)?;
        let end = parse_port(to)?;
        if end < start {
            return Err(format!("{ERR_INVALID_RULE}: port"));
        }
        if start == end {
            return Ok(start.to_string());
        }
        return Ok(format!("{start}-{end}"));
    }
    let port = parse_port(raw)?;
    Ok(port.to_string())
}

fn parse_port(raw: &str) -> Result<u16, String> {
    let port: i32 = raw
        .trim()
        .parse()
        .map_err(|_| format!("{ERR_INVALID_RULE}: port"))?;
    if !(1..=65535).contains(&port) {
        return Err(format!("{ERR_INVALID_RULE}: port"));
    }
    Ok(port as u16)
}

fn normalize_source(raw: &str, stack: &str) -> Result<String, String> {
    let raw = raw.trim();
    if raw.is_empty()
        || raw == "*"
        || raw.eq_ignore_ascii_case("any")
        || (raw == "0.0.0.0/0" && stack == v2::FIREWALL_STACK_V4)
        || (raw == "::/0" && stack == v2::FIREWALL_STACK_V6)
    {
        return Ok(String::new());
    }
    if raw.contains('/') {
        let net: IpNet = raw
            .parse()
            .map_err(|_| format!("{ERR_INVALID_RULE}: source"))?;
        match_stack_addr(net.addr(), stack)?;
        return Ok(net.trunc().to_string());
    }
    let addr: IpAddr = raw
        .parse()
        .map_err(|_| format!("{ERR_INVALID_RULE}: source"))?;
    match_stack_addr(addr, stack)?;
    match addr {
        IpAddr::V4(v4) => Ok(format!("{v4}/32")),
        IpAddr::V6(v6) => Ok(format!("{v6}/128")),
    }
}

fn match_stack_addr(addr: IpAddr, stack: &str) -> Result<(), String> {
    if (stack == v2::FIREWALL_STACK_V4 && addr.is_ipv4())
        || (stack == v2::FIREWALL_STACK_V6 && addr.is_ipv6())
    {
        Ok(())
    } else {
        Err(ERR_STACK_SOURCE.to_string())
    }
}

pub fn apply_default_deny_view(
    mut intent: v2::FirewallIntent,
    blocked: bool,
) -> v2::FirewallIntent {
    if blocked {
        intent.default_deny4 = false;
        intent.default_deny6 = false;
    }
    intent
}

pub fn display_ssh_port(intent_port: &str, snap_port: &str, applied: bool) -> String {
    let intent_port = intent_port.trim();
    let snap_port = snap_port.trim();
    if applied && !intent_port.is_empty() {
        return intent_port.to_string();
    }
    if !snap_port.is_empty() {
        return snap_port.to_string();
    }
    intent_port.to_string()
}

fn is_ssh_keep(rule: &v2::FirewallRule) -> bool {
    rule.origin
        .trim()
        .eq_ignore_ascii_case(v2::FIREWALL_ORIGIN_KEEP)
        && rule.comment.trim().eq_ignore_ascii_case("SSH")
}

pub fn rewrite_keep_ssh(
    keep: Vec<v2::FirewallRule>,
    ssh_port: &str,
    stack_v4: bool,
    stack_v6: bool,
) -> Vec<v2::FirewallRule> {
    let ssh_port = ssh_port.trim();
    let (allow_v4, allow_v6) = if !stack_v4 && !stack_v6 {
        (true, true)
    } else {
        (stack_v4, stack_v6)
    };
    let stack_allowed = |s: &str| match s {
        v2::FIREWALL_STACK_V4 => allow_v4,
        v2::FIREWALL_STACK_V6 => allow_v6,
        _ => false,
    };

    let mut out = Vec::with_capacity(keep.len() + 2);
    let mut stacks = HashSet::new();
    for rule in keep {
        if !stack_allowed(&rule.stack) {
            continue;
        }
        if is_ssh_keep(&rule) {
            stacks.insert(rule.stack.clone());
            if ssh_port.is_empty() {
                out.push(rule);
            }
            continue;
        }
        out.push(rule);
    }
    if ssh_port.is_empty() {
        return out;
    }
    if stacks.is_empty() {
        if allow_v4 {
            stacks.insert(v2::FIREWALL_STACK_V4.to_string());
        }
        if allow_v6 {
            stacks.insert(v2::FIREWALL_STACK_V6.to_string());
        }
    }
    for stack in [v2::FIREWALL_STACK_V4, v2::FIREWALL_STACK_V6] {
        if !stacks.contains(stack) {
            continue;
        }
        out.push(v2::FirewallRule {
            id: format!("keep-{stack}-{ssh_port}"),
            enabled: true,
            action: v2::FIREWALL_ACTION_ALLOW.to_string(),
            protocol: v2::FIREWALL_PROTO_TCP.to_string(),
            port: ssh_port.to_string(),
            source: String::new(),
            stack: stack.to_string(),
            comment: "SSH".to_string(),
            origin: v2::FIREWALL_ORIGIN_KEEP.to_string(),
            priority: 1,
            inbound_id: String::new(),
            host_key: String::new(),
        });
    }
    out
}

pub fn drop_orphan_inbound_rules(
    rules: Vec<v2::FirewallRule>,
    live: Option<&HashSet<String>>,
) -> Vec<v2::FirewallRule> {
    let Some(live) = live else {
        return rules;
    };
    rules
        .into_iter()
        .filter(|rule| {
            if rule
                .origin
                .trim()
                .eq_ignore_ascii_case(v2::FIREWALL_ORIGIN_INBOUND)
            {
                let id = rule.inbound_id.trim();
                !id.is_empty() && live.contains(id)
            } else {
                true
            }
        })
        .collect()
}

pub fn drop_owned_host_noise(rules: Vec<v2::FirewallHostRule>) -> Vec<v2::FirewallHostRule> {
    if rules.is_empty() {
        return rules;
    }
    rules
        .into_iter()
        .filter(|rule| !owned_host_noise(rule))
        .collect()
}

fn owned_host_noise(rule: &v2::FirewallHostRule) -> bool {
    let raw = format!("{} {} {}", rule.raw, rule.comment, rule.key)
        .trim()
        .to_ascii_lowercase();
    if raw.contains("lite_plus") || raw.contains("lite-plus:") {
        return true;
    }
    let line = rule.raw.trim().to_ascii_lowercase();
    if line.starts_with("type ") || line.starts_with("policy ") || line.starts_with("hook ") {
        return true;
    }
    line.contains("hook") && line.contains("priority")
}

fn unsourced_firewall_source(raw: &str) -> bool {
    let raw = raw.trim();
    raw.is_empty()
        || raw == "*"
        || raw.eq_ignore_ascii_case("any")
        || raw == "0.0.0.0/0"
        || raw == "::/0"
}

pub fn attach_keep_rules(
    mut intent: v2::FirewallIntent,
    keep: Vec<v2::FirewallRule>,
) -> v2::FirewallIntent {
    if !intent.default_deny4 && !intent.default_deny6 {
        return intent;
    }
    let mut seen = HashSet::with_capacity(intent.rules.len());
    for rule in &intent.rules {
        if !rule.enabled || !rule.action.eq_ignore_ascii_case(v2::FIREWALL_ACTION_ALLOW) {
            continue;
        }
        if !unsourced_firewall_source(&rule.source) {
            continue;
        }
        seen.insert(format!("{}/{}/{}", rule.protocol, rule.port, rule.stack));
    }
    let mut extra = Vec::with_capacity(keep.len());
    for rule in keep {
        if rule.stack == v2::FIREWALL_STACK_V4 && !intent.default_deny4 {
            continue;
        }
        if rule.stack == v2::FIREWALL_STACK_V6 && !intent.default_deny6 {
            continue;
        }
        let key = format!("{}/{}/{}", rule.protocol, rule.port, rule.stack);
        if seen.contains(&key) {
            continue;
        }
        seen.insert(key);
        extra.push(rule);
    }
    if extra.is_empty() {
        return intent;
    }
    extra.extend(intent.rules);
    intent.rules = extra;
    intent
}

pub fn default_deny_conflict(backend: &str, outer: &[String]) -> bool {
    if backend == v2::FIREWALL_BACKEND_UFW || backend == v2::FIREWALL_BACKEND_FIREWALLD {
        return false;
    }
    outer.iter().any(|name| {
        matches!(
            name.trim().to_ascii_lowercase().as_str(),
            v2::FIREWALL_BACKEND_UFW | v2::FIREWALL_BACKEND_FIREWALLD
        )
    })
}

/// 1:1 with web/firewall/link.go:ListenHoles (inbound-linked allows already live in intent.rules).
pub fn listen_holes(_node_uuid: &str, _intent: &v2::FirewallIntent) -> Vec<v2::FirewallHole> {
    Vec::new()
}

pub fn node_supports(client: &Client) -> bool {
    client.remote_protocol == 2
        && client.remote_control_enabled
        && client.firewall
        && client.firewall_version >= v2::FIREWALL_VERSION
}

pub fn unavailable_reason(client: &Client) -> &'static str {
    if client.remote_protocol != 2 {
        return "agent_old";
    }
    if !client.remote_control_enabled {
        return "remote_off";
    }
    if !client.firewall || client.firewall_version < v2::FIREWALL_VERSION {
        return "agent_old";
    }
    ""
}

pub fn default_deny_enabling(prev: &v2::FirewallIntent, intent: &v2::FirewallIntent) -> bool {
    let prev_on = prev.default_deny4 || prev.default_deny6;
    let next_on = intent.default_deny4 || intent.default_deny6;
    !prev_on && next_on
}

pub fn apply_in_flight(row: &ClientFirewallIntent) -> bool {
    if row.delivery_status != fwstore::DELIVERY_SENT {
        return false;
    }
    let Some(updated_at) = row.delivery_updated_at else {
        return false;
    };
    let window = chrono::Duration::from_std(APPLY_WAIT + APPLY_RETRY_SKEW)
        .unwrap_or_else(|_| chrono::Duration::seconds(75));
    (Utc::now() - updated_at) < window
}

pub fn default_deny_rejected(result: &v2::FirewallResultParams) -> bool {
    if result.default_deny_blocked {
        return true;
    }
    result
        .error
        .to_ascii_lowercase()
        .contains("default deny conflicts")
}

// ============================================================================
// FirewallService: async delivery, waiters, reconnect sync (1:1 with delivery.go)
// ============================================================================

struct WaitGuard<'a> {
    waiters: &'a Mutex<HashMap<String, oneshot::Sender<v2::FirewallResultParams>>>,
    request_id: String,
}

impl Drop for WaitGuard<'_> {
    fn drop(&mut self) {
        self.waiters.lock().unwrap().remove(&self.request_id);
    }
}

pub struct FirewallService {
    db: Arc<DbCore>,
    config: Arc<ConfigStore>,
    clients: Arc<ClientService>,
    metrics: Arc<MetricStoreService>,
    agent_hub: Arc<AgentHub>,
    waiters: Mutex<HashMap<String, oneshot::Sender<v2::FirewallResultParams>>>,
}

impl FirewallService {
    pub fn new(
        db: Arc<DbCore>,
        config: Arc<ConfigStore>,
        clients: Arc<ClientService>,
        metrics: Arc<MetricStoreService>,
        agent_hub: Arc<AgentHub>,
    ) -> Self {
        Self {
            db,
            config,
            clients,
            metrics,
            agent_hub,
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
    ) -> (WaitGuard<'_>, oneshot::Receiver<v2::FirewallResultParams>) {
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

    pub fn save_clean_snapshot(
        &self,
        client_uuid: &str,
        mut snapshot: v2::FirewallResultParams,
    ) -> Result<(), String> {
        snapshot.host_rules = drop_owned_host_noise(snapshot.host_rules);
        fwstore::save_snapshot(&self.db, client_uuid, &snapshot)
    }

    pub fn complete_result(&self, uuid: &str, result: v2::FirewallResultParams) {
        if result.kind == v2::FIREWALL_KIND_APPLY {
            let mut status = fwstore::DELIVERY_FAILED;
            let mut err_text = result.error.as_str();
            let mut applied = 0u64;
            match result.status.as_str() {
                v2::FIREWALL_STATUS_OK => {
                    status = fwstore::DELIVERY_APPLIED;
                    err_text = "";
                    applied = result.revision;
                }
                v2::FIREWALL_STATUS_UNSUPPORTED => {
                    status = fwstore::DELIVERY_UNSUPPORTED;
                }
                v2::FIREWALL_STATUS_ROLLED_BACK => {
                    status = fwstore::DELIVERY_FAILED;
                }
                _ => {}
            }
            let _ = fwstore::mark_delivery(&self.db, uuid, status, err_text, applied);
            if default_deny_rejected(&result) {
                let _ = fwstore::disable_default_deny(&self.db, uuid);
            }
        }
        let _ = self.save_clean_snapshot(uuid, result.clone());
        let tx = self.waiters.lock().unwrap().remove(&result.request_id);
        if let Some(tx) = tx {
            let _ = tx.send(result);
        }
    }

    pub async fn dispatch_snapshot(
        &self,
        uuid: &str,
    ) -> Result<(v2::FirewallResultParams, bool), String> {
        let request_id = Self::new_request_id();
        let (_guard, rx) = self.start_wait(&request_id);
        let params = serde_json::to_value(v2::FirewallSnapshotParams { request_id })
            .unwrap_or(serde_json::Value::Null);
        let blocked = self.metrics.entity_writes_blocked(uuid);
        let mut ok = false;
        self.agent_hub.guard_remote_delivery(
            || remote_management_enabled(&self.config),
            || {
                ok = self.agent_hub.dispatch_v2_event(
                    uuid,
                    v2::METHOD_AGENT_FIREWALL_SNAPSHOT,
                    params,
                    blocked,
                );
            },
        );
        if !ok {
            return Err(ERR_QUEUE_FULL.to_string());
        }
        if !self.is_agent_online(uuid) {
            return Ok((v2::FirewallResultParams::default(), false));
        }
        match tokio::time::timeout(SNAPSHOT_WAIT, rx).await {
            Ok(Ok(result)) => Ok((result, true)),
            _ => Ok((v2::FirewallResultParams::default(), false)),
        }
    }

    pub async fn dispatch_apply(
        &self,
        uuid: &str,
        intent: v2::FirewallIntent,
        holes: Vec<v2::FirewallHole>,
    ) -> (v2::FirewallResultParams, bool) {
        let request_id = Self::new_request_id();
        let (_guard, rx) = self.start_wait(&request_id);
        if !self.send_apply_event(uuid, request_id, intent, holes) {
            return (v2::FirewallResultParams::default(), false);
        }
        match tokio::time::timeout(APPLY_WAIT, rx).await {
            Ok(Ok(result)) => (result, true),
            _ => (v2::FirewallResultParams::default(), false),
        }
    }

    pub fn dispatch_apply_nowait(
        &self,
        uuid: &str,
        intent: v2::FirewallIntent,
        holes: Vec<v2::FirewallHole>,
    ) {
        let request_id = Self::new_request_id();
        let _ = self.send_apply_event(uuid, request_id, intent, holes);
    }

    fn send_apply_event(
        &self,
        uuid: &str,
        request_id: String,
        intent: v2::FirewallIntent,
        holes: Vec<v2::FirewallHole>,
    ) -> bool {
        let params = serde_json::to_value(v2::FirewallApplyParams {
            request_id,
            intent,
            listen_holes: holes,
        })
        .unwrap_or(serde_json::Value::Null);
        let blocked = self.metrics.entity_writes_blocked(uuid);
        let mut queued = false;
        self.agent_hub.guard_remote_delivery(
            || remote_management_enabled(&self.config),
            || {
                queued = self.agent_hub.dispatch_v2_event(
                    uuid,
                    v2::METHOD_AGENT_FIREWALL_APPLY,
                    params,
                    blocked,
                );
            },
        );
        if !queued {
            let _ = fwstore::mark_delivery(&self.db, uuid, fwstore::DELIVERY_FAILED, ERR_QUEUE_FULL, 0);
            return false;
        }
        if !self.is_agent_online(uuid) {
            let _ = fwstore::mark_delivery(&self.db, uuid, fwstore::DELIVERY_QUEUED, "", 0);
            return false;
        }
        let _ = fwstore::mark_delivery(&self.db, uuid, fwstore::DELIVERY_SENT, "", 0);
        true
    }

    pub fn clear_node(&self, uuid: &str) {
        let uuid = uuid.trim();
        if uuid.is_empty() {
            return;
        }
        let Ok(Some(row)) = fwstore::get(&self.db, uuid) else {
            return;
        };
        let intent = fwstore::intent_from_row(Some(&row));
        if intent.revision == 0
            && !intent.block_ping4
            && !intent.block_ping6
            && !intent.default_deny4
            && !intent.default_deny6
            && intent.ssh_port.trim().is_empty()
            && intent.rules.is_empty()
        {
            return;
        }
        if !self.is_agent_online(uuid) {
            return;
        }
        let empty = v2::FirewallIntent {
            revision: intent.revision + 1,
            rules: Vec::new(),
            ..Default::default()
        };
        self.dispatch_apply_nowait(uuid, empty, Vec::new());
    }

    pub async fn dispatch_adopt(
        &self,
        uuid: &str,
        keys: Vec<String>,
    ) -> (v2::FirewallResultParams, bool) {
        let request_id = Self::new_request_id();
        let (_guard, rx) = self.start_wait(&request_id);
        let params = serde_json::to_value(v2::FirewallAdoptParams { request_id, keys })
            .unwrap_or(serde_json::Value::Null);
        let blocked = self.metrics.entity_writes_blocked(uuid);
        let mut ok = false;
        self.agent_hub.guard_remote_delivery(
            || remote_management_enabled(&self.config),
            || {
                ok = self.agent_hub.dispatch_v2_event(
                    uuid,
                    v2::METHOD_AGENT_FIREWALL_ADOPT,
                    params,
                    blocked,
                );
            },
        );
        if !ok || !self.is_agent_online(uuid) {
            return (v2::FirewallResultParams::default(), false);
        }
        match tokio::time::timeout(APPLY_WAIT, rx).await {
            Ok(Ok(result)) => (result, true),
            _ => (v2::FirewallResultParams::default(), false),
        }
    }

    pub async fn dispatch_install(
        &self,
        uuid: &str,
    ) -> Result<(v2::FirewallResultParams, bool), String> {
        let request_id = Self::new_request_id();
        let (_guard, rx) = self.start_wait(&request_id);
        let params = serde_json::to_value(v2::FirewallInstallParams { request_id })
            .unwrap_or(serde_json::Value::Null);
        let blocked = self.metrics.entity_writes_blocked(uuid);
        let mut ok = false;
        self.agent_hub.guard_remote_delivery(
            || remote_management_enabled(&self.config),
            || {
                ok = self.agent_hub.dispatch_v2_event(
                    uuid,
                    v2::METHOD_AGENT_FIREWALL_INSTALL,
                    params,
                    blocked,
                );
            },
        );
        if !ok {
            return Err(ERR_QUEUE_FULL.to_string());
        }
        if !self.is_agent_online(uuid) {
            return Ok((v2::FirewallResultParams::default(), false));
        }
        match tokio::time::timeout(INSTALL_WAIT, rx).await {
            Ok(Ok(result)) => Ok((result, true)),
            _ => Ok((v2::FirewallResultParams::default(), false)),
        }
    }

    pub fn push_pending(&self, uuid: &str) {
        if uuid.is_empty() {
            let Ok(rows) = fwstore::due_applies(&self.db) else {
                return;
            };
            for row in rows {
                self.push_row(row, false);
            }
            return;
        }
        let Ok(Some(row)) = fwstore::get(&self.db, uuid) else {
            return;
        };
        self.push_row(row, false);
    }

    pub fn sync_on_connect(&self, uuid: &str) {
        let uuid = uuid.trim();
        if uuid.is_empty() {
            return;
        }
        let Ok(Some(row)) = fwstore::get(&self.db, uuid) else {
            return;
        };
        self.push_row(row, true);
    }

    fn push_row(&self, mut row: ClientFirewallIntent, force: bool) {
        if !remote_management_enabled(&self.config) || row.revision == 0 {
            return;
        }
        let mut intent = fwstore::intent_from_row(Some(&row));
        let mut policy_changed = false;
        if intent.default_deny4 || intent.default_deny6 {
            if let Some(snap) = fwstore::snapshot_from_row(Some(&row)) {
                if default_deny_rejected(&snap) {
                    let _ = fwstore::disable_default_deny(&self.db, &row.client);
                    row.default_deny4 = false;
                    row.default_deny6 = false;
                    intent.default_deny4 = false;
                    intent.default_deny6 = false;
                    policy_changed = true;
                }
            }
        }
        match fwstore::heal_paired_policy(&self.db, &mut row) {
            Err(err) => {
                log::warn(
                    "firewall",
                    &format!("firewall heal paired policy {}: {err}", row.client),
                );
            }
            Ok(true) => {
                policy_changed = true;
                intent = fwstore::intent_from_row(Some(&row));
            }
            Ok(false) => {}
        }
        if !force && !policy_changed && row.applied_revision >= row.revision {
            return;
        }
        if !force && apply_in_flight(&row) {
            return;
        }
        let Ok(Some(client)) = self.clients.get_client_by_uuid(&row.client) else {
            return;
        };
        if agent_remote_allowed(&client).is_err() {
            return;
        }
        if !client.firewall || client.firewall_version < v2::FIREWALL_VERSION {
            return;
        }
        let holes = listen_holes(&row.client, &intent);
        self.dispatch_apply_nowait(&row.client, intent, holes);
    }

    pub async fn guard_default_deny(
        &self,
        uuid: &str,
        prev: &v2::FirewallIntent,
        intent: &v2::FirewallIntent,
    ) -> Result<(), String> {
        if !intent.default_deny4 && !intent.default_deny6 {
            return Ok(());
        }
        let enabling = default_deny_enabling(prev, intent);
        let row = fwstore::get(&self.db, uuid).ok().flatten();
        let mut snap = fwstore::snapshot_from_row(row.as_ref());
        if enabling || snap.is_none() {
            match self.dispatch_snapshot(uuid).await {
                Err(err) if enabling => return Err(err),
                Ok((result, true)) => {
                    let _ = self.save_clean_snapshot(uuid, result.clone());
                    snap = Some(result);
                }
                _ => {}
            }
        }
        if let Some(s) = snap {
            if default_deny_rejected(&s) || default_deny_conflict(&s.backend, &s.outer_managers) {
                return Err(ERR_DEFAULT_DENY_CONFLICT.to_string());
            }
            return Ok(());
        }
        if enabling {
            return Err(ERR_DEFAULT_DENY_NEED_SCAN.to_string());
        }
        Ok(())
    }

    pub fn ensure_apply_allowed(&self, uuid: &str) -> Result<(), String> {
        if !remote_management_enabled(&self.config) {
            return Err(ERR_SITE_REMOTE_OFF.to_string());
        }
        let Some(client) = self.clients.get_client_by_uuid(uuid)? else {
            return Err("client not found".to_string());
        };
        match unavailable_reason(&client) {
            "agent_old" => {
                if client.remote_protocol == 2
                    && (!client.firewall || client.firewall_version < v2::FIREWALL_VERSION)
                {
                    return Err(ERR_FIREWALL_UNSUPPORTED.to_string());
                }
                Err(ERR_AGENT_TOO_OLD.to_string())
            }
            "remote_off" => Err(ERR_AGENT_REMOTE_OFF.to_string()),
            _ => Ok(()),
        }
    }

    pub fn inbound_linked(&self, node_uuid: &str, inbound_id: &str) -> bool {
        let Ok(Some(row)) = fwstore::get(&self.db, node_uuid) else {
            return false;
        };
        fwstore::intent_from_row(Some(&row))
            .rules
            .iter()
            .any(|r| r.origin == v2::FIREWALL_ORIGIN_INBOUND && r.inbound_id == inbound_id)
    }

    pub async fn wait_apply(
        &self,
        node_uuid: &str,
        intent: v2::FirewallIntent,
        holes: Vec<v2::FirewallHole>,
    ) -> Result<(), String> {
        if !matches!(self.clients.get_client_by_uuid(node_uuid), Ok(Some(_))) {
            return Ok(());
        }
        let (result, got) = self.dispatch_apply(node_uuid, intent, holes).await;
        if got && !result.status.is_empty() && result.status != v2::FIREWALL_STATUS_OK {
            let msg = result.error.trim();
            return Err(if msg.is_empty() {
                "firewall apply failed".to_string()
            } else {
                msg.to_string()
            });
        }
        let row = fwstore::get(&self.db, node_uuid)?;
        if let Some(ref r) = row {
            if r.delivery_status == fwstore::DELIVERY_FAILED {
                let msg = r.delivery_error.trim();
                return Err(if msg.is_empty() {
                    "firewall apply failed".to_string()
                } else {
                    msg.to_string()
                });
            }
        }
        if !got {
            if row
                .as_ref()
                .map_or(false, |r| r.delivery_status == fwstore::DELIVERY_QUEUED)
            {
                return Ok(());
            }
            return Err("firewall command timed out".to_string());
        }
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Inbound firewall linking (1:1 web/firewall/link.go)
    // ------------------------------------------------------------------------

    fn client_exists(&self, node_uuid: &str) -> bool {
        matches!(self.clients.get_client_by_uuid(node_uuid), Ok(Some(_)))
    }

    pub async fn link_inbound(
        &self,
        node_uuid: &str,
        inbound: &crate::nodemgt::models::Inbound,
    ) -> Result<(), String> {
        let cfg = crate::nodemgt::inboundcfg::parse(&inbound.settings_json);
        self.replace_inbound_rules(node_uuid, inbound, &cfg, true)
            .await
    }

    pub async fn unlink_inbound(&self, node_uuid: &str, inbound_id: &str) -> Result<(), String> {
        let placeholder = crate::nodemgt::models::Inbound {
            id: inbound_id.to_string(),
            node_uuid: node_uuid.to_string(),
            ..Default::default()
        };
        let cfg = crate::nodemgt::inboundcfg::Settings::default();
        self.replace_inbound_rules(node_uuid, &placeholder, &cfg, false)
            .await
    }

    async fn replace_inbound_rules(
        &self,
        node_uuid: &str,
        inbound: &crate::nodemgt::models::Inbound,
        cfg: &crate::nodemgt::inboundcfg::Settings,
        add: bool,
    ) -> Result<(), String> {
        let node_uuid = node_uuid.trim();
        if node_uuid.is_empty() || inbound.id.trim().is_empty() {
            return Ok(());
        }
        if !self.client_exists(node_uuid) {
            if add {
                return Ok(());
            }
            return self.drop_inbound_rules_local(node_uuid, &inbound.id);
        }
        let row = fwstore::ensure_row(&self.db, node_uuid)?;
        let raw_intent = fwstore::intent_from_row(Some(&row));
        let mut intent = normalize_intent(raw_intent.clone()).unwrap_or(raw_intent);
        let mut had = false;
        let mut kept = Vec::with_capacity(intent.rules.len());
        for rule in intent.rules {
            if rule.origin == v2::FIREWALL_ORIGIN_INBOUND && rule.inbound_id == inbound.id {
                had = true;
                continue;
            }
            kept.push(rule);
        }
        intent.rules = kept;
        if add && inbound.port > 0 {
            let listen_net = if inbound.protocol.eq_ignore_ascii_case("shadowsocks") {
                crate::nodemgt::inboundcfg::effective_ss_network(cfg).to_string()
            } else {
                cfg.transport.clone()
            };
            let proto = protocol_for_inbound(&inbound.protocol, &listen_net);
            let mut priority = next_priority(&intent.rules);
            for stack in stacks_for_inbound(&cfg.stack) {
                let base = v2::FirewallRule {
                    enabled: inbound.enabled,
                    action: v2::FIREWALL_ACTION_ALLOW.to_string(),
                    protocol: proto.to_string(),
                    port: inbound.port.to_string(),
                    stack: stack.to_string(),
                    origin: v2::FIREWALL_ORIGIN_INBOUND.to_string(),
                    priority,
                    inbound_id: inbound.id.clone(),
                    ..Default::default()
                };
                for mut expanded in expand_protocols(base) {
                    expanded.comment = inbound_comment(
                        &inbound.name,
                        &inbound.protocol,
                        &expanded.protocol,
                        stack,
                        inbound.port,
                    );
                    let rule = normalize_rule(expanded)?;
                    let before = intent.rules.len();
                    intent.rules = upsert_rule_by_identity(intent.rules, rule);
                    if intent.rules.len() > before {
                        priority = (priority + 1).min(MAX_PRIORITY);
                    }
                }
            }
        } else if !had {
            return Ok(());
        }
        let saved = fwstore::save_intent(&self.db, node_uuid, intent)?;
        let applied = fwstore::intent_from_row(Some(&saved));
        let holes = listen_holes(node_uuid, &applied);
        self.wait_apply(node_uuid, applied, holes).await
    }

    fn drop_inbound_rules_local(&self, node_uuid: &str, inbound_id: &str) -> Result<(), String> {
        let Some(row) = fwstore::get(&self.db, node_uuid)? else {
            return Ok(());
        };
        let mut intent = fwstore::intent_from_row(Some(&row));
        let mut kept = Vec::with_capacity(intent.rules.len());
        let mut removed = false;
        for rule in intent.rules {
            if rule.origin == v2::FIREWALL_ORIGIN_INBOUND && rule.inbound_id == inbound_id {
                removed = true;
                continue;
            }
            kept.push(rule);
        }
        if !removed {
            return Ok(());
        }
        intent.rules = kept;
        let _ = fwstore::save_intent(&self.db, node_uuid, intent)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundFirewallOp {
    None,
    Link,
    Unlink,
}

pub fn planned_inbound_firewall_op(
    was_linked: bool,
    want_allow: Option<bool>,
    prev: Option<&crate::nodemgt::models::Inbound>,
    next: &crate::nodemgt::models::Inbound,
    next_cfg: &crate::nodemgt::inboundcfg::Settings,
) -> InboundFirewallOp {
    let Some(allow) = want_allow else {
        return InboundFirewallOp::None;
    };
    if allow {
        if !was_linked
            || prev.is_none()
            || inbound_firewall_spec_changed(prev.unwrap(), next, next_cfg)
        {
            return InboundFirewallOp::Link;
        }
        return InboundFirewallOp::None;
    }
    if was_linked {
        return InboundFirewallOp::Unlink;
    }
    InboundFirewallOp::None
}

fn inbound_firewall_spec_changed(
    prev: &crate::nodemgt::models::Inbound,
    next: &crate::nodemgt::models::Inbound,
    next_cfg: &crate::nodemgt::inboundcfg::Settings,
) -> bool {
    if prev.enabled != next.enabled || prev.port != next.port {
        return true;
    }
    if !prev.protocol.eq_ignore_ascii_case(&next.protocol) {
        return true;
    }
    let prev_cfg = crate::nodemgt::inboundcfg::parse(&prev.settings_json);
    if !prev_cfg
        .stack
        .trim()
        .eq_ignore_ascii_case(next_cfg.stack.trim())
    {
        return true;
    }
    if next.protocol.eq_ignore_ascii_case("shadowsocks") {
        if crate::nodemgt::inboundcfg::effective_ss_network(&prev_cfg)
            != crate::nodemgt::inboundcfg::effective_ss_network(next_cfg)
        {
            return true;
        }
        if prev_cfg.ss_network.trim().is_empty() && !next_cfg.ss_network.trim().is_empty() {
            return true;
        }
    } else if !prev_cfg
        .transport
        .trim()
        .eq_ignore_ascii_case(next_cfg.transport.trim())
    {
        return true;
    }
    false
}

fn next_priority(rules: &[v2::FirewallRule]) -> i32 {
    let mut max = DEFAULT_PRIO;
    for rule in rules {
        if rule.priority > max {
            max = rule.priority;
        }
    }
    (max + 1).min(MAX_PRIORITY)
}
