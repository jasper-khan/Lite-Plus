use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tokio::sync::watch;

use crate::nodemgt::cert;
use crate::nodemgt::inboundcfg;
use crate::nodemgt::models::*;
use crate::nodemgt::store::{NodeMgtStore, StoreResult};
use crate::utils::secretcrypt;

// ============================================================================
// SubNode & Assembly (1:1 nodemgt/sub/sub.go + foruser.go)
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubNode {
    pub name: String,
    pub protocol: String,
    pub host: String,
    pub port: i32,
    pub uuid: String,
    pub username: String,
    pub password: String,
    pub security: String,
    #[serde(rename = "type")]
    pub transport_type: String,
    pub path: String,
    pub host_header: String,
    pub sni: String,
    pub flow: String,
    pub fingerprint: String,
    pub public_key: String,
    pub short_id: String,
    pub spider_x: String,
    pub service_name: String,
    pub alpn: String,
    pub mode: String,
    pub cipher: String,
}

#[derive(Debug, Clone, Default)]
struct NodeAddr {
    ipv4: String,
    ipv6: String,
}

impl NodeAddr {
    fn for_stack(&self, stack: &str) -> String {
        let v4 = self.ipv4.trim();
        let v6 = self.ipv6.trim();
        match stack.trim().to_ascii_lowercase().as_str() {
            "ipv4" => {
                if !v4.is_empty() {
                    v4.to_string()
                } else {
                    v6.to_string()
                }
            }
            _ => {
                if !v6.is_empty() {
                    v6.to_string()
                } else {
                    v4.to_string()
                }
            }
        }
    }
}

fn parse_node_host(raw: &str) -> NodeAddr {
    let raw = raw.trim();
    if raw.is_empty() {
        return NodeAddr::default();
    }
    if let Ok(IpAddr::V6(v6)) = raw.parse::<IpAddr>() {
        if v6.to_ipv4_mapped().is_none() {
            return NodeAddr {
                ipv4: String::new(),
                ipv6: raw.to_string(),
            };
        }
    }
    NodeAddr {
        ipv4: raw.to_string(),
        ipv6: String::new(),
    }
}

fn string_hosts(hosts: Option<&HashMap<String, String>>) -> HashMap<String, NodeAddr> {
    let Some(hosts) = hosts else {
        return HashMap::new();
    };
    hosts
        .iter()
        .map(|(k, v)| (k.clone(), parse_node_host(v)))
        .collect()
}

pub fn parse_extra_urls(raw: &str) -> Vec<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Vec::new();
    }
    raw.split('\n')
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(String::from)
        .collect()
}

pub fn for_user(store: &NodeMgtStore, user: &NodeUser) -> StoreResult<Vec<SubNode>> {
    if is_relay_user(&user.kind, &user.username) {
        return Ok(Vec::new());
    }
    let grants = store.list_grants(&user.id)?;
    let granted: HashSet<String> = grants.into_iter().map(|g| g.inbound_id).collect();
    let inbounds = store.list_inbounds("")?;
    let creds = store.list_credentials(&user.id)?;
    let certs = store.list_certs("")?;
    let mut node_uuids = Vec::new();
    for ib in &inbounds {
        if granted.contains(&ib.id) {
            node_uuids.push(ib.node_uuid.clone());
        }
    }
    let raw_addrs = store.client_share_addrs(&node_uuids)?;
    let node_hosts: HashMap<String, NodeAddr> = raw_addrs
        .into_iter()
        .map(|(k, (v4, v6))| (k, NodeAddr { ipv4: v4, ipv6: v6 }))
        .collect();
    Ok(assemble_with_addrs(
        user,
        &inbounds,
        &creds,
        Some(&granted),
        &node_hosts,
        &certs,
    ))
}

pub fn assemble(
    user: &NodeUser,
    inbounds: &[Inbound],
    creds: &[Credential],
    granted: Option<&HashSet<String>>,
    node_hosts: Option<&HashMap<String, String>>,
) -> Vec<SubNode> {
    assemble_with_certs(user, inbounds, creds, granted, node_hosts, &[])
}

pub fn assemble_with_certs(
    user: &NodeUser,
    inbounds: &[Inbound],
    creds: &[Credential],
    granted: Option<&HashSet<String>>,
    node_hosts: Option<&HashMap<String, String>>,
    certs: &[Certificate],
) -> Vec<SubNode> {
    let addrs = string_hosts(node_hosts);
    assemble_with_addrs(user, inbounds, creds, granted, &addrs, certs)
}

struct CertDomainIndex {
    by_id: HashMap<String, String>,
    by_node: HashMap<String, String>,
}

impl CertDomainIndex {
    fn from_certs(certs: &[Certificate]) -> Self {
        let mut by_id = HashMap::new();
        let mut by_node = HashMap::new();
        let now = Utc::now();
        for row in certs {
            if !row.status.trim().eq_ignore_ascii_case(CERT_ISSUED) {
                continue;
            }
            let domain = cert::usable_share_host(&row.domain, &row.share_domain);
            if domain.is_empty() {
                continue;
            }
            if let Some(na) = row.not_after {
                if na <= now {
                    continue;
                }
            }
            by_id.insert(row.id.clone(), domain.clone());
            by_node.entry(row.node_uuid.clone()).or_insert(domain);
        }
        Self { by_id, by_node }
    }

    fn domain_for(&self, node_uuid: &str, cert_id: &str) -> String {
        if let Some(d) = self.by_id.get(cert_id) {
            if !d.trim().is_empty() {
                return d.trim().to_string();
            }
        }
        self.by_node
            .get(node_uuid)
            .map(|d| d.trim().to_string())
            .unwrap_or_default()
    }
}

fn assemble_with_addrs(
    user: &NodeUser,
    inbounds: &[Inbound],
    creds: &[Credential],
    granted: Option<&HashSet<String>>,
    node_hosts: &HashMap<String, NodeAddr>,
    certs: &[Certificate],
) -> Vec<SubNode> {
    let mut uuid = String::new();
    let mut password = String::new();
    let now = Utc::now();
    for c in creds {
        if !c.enabled {
            continue;
        }
        if let Some(exp) = c.expires_at {
            if exp <= now {
                continue;
            }
        }
        let secret = if !c.secret_material.is_empty() {
            &c.secret_material
        } else {
            &c.uuid
        };
        if !c.uuid.is_empty() && uuid.is_empty() {
            uuid = c.uuid.clone();
        }
        if password.is_empty() && !secret.is_empty() {
            password = secret.clone();
        }
    }
    if password.is_empty() {
        password = uuid.clone();
    }
    let cert_domains = CertDomainIndex::from_certs(certs);
    let mut ordered: Vec<&Inbound> = inbounds.iter().collect();
    ordered.sort_by(|a, b| {
        a.sort_index
            .cmp(&b.sort_index)
            .then_with(|| a.created_at.cmp(&b.created_at))
    });

    let mut nodes = Vec::new();
    for ib in ordered {
        if !ib.enabled {
            continue;
        }
        if let Some(g) = granted {
            if !g.contains(&ib.id) {
                continue;
            }
        }
        let cfg = inboundcfg::parse(&ib.settings_json);
        let default_addr = NodeAddr::default();
        let addrs = node_hosts.get(&ib.node_uuid).unwrap_or(&default_addr);
        let Some((host, port)) = share_address(ib, &cfg, addrs, &cert_domains) else {
            continue;
        };
        let mut security = cfg.security.trim().to_ascii_lowercase();
        if security.is_empty() {
            security = "none".to_string();
        }
        let mut transport = cfg.transport.trim().to_ascii_lowercase();
        if transport.is_empty() || ib.protocol.eq_ignore_ascii_case("shadowsocks") {
            transport = "tcp".to_string();
        }
        let flow = share_flow(ib, &cfg, user, &transport, &security);
        let (path, host_header, service_name, mode) = share_transport_fields(&transport, &cfg);
        let mut sni = inboundcfg::share_sni(&cfg);
        if sni.is_empty() && security == "tls" {
            sni = cert_domains.domain_for(&ib.node_uuid, &cfg.cert_id);
        }
        let fingerprint = if ib.protocol.eq_ignore_ascii_case("hysteria2")
            || ib.protocol.eq_ignore_ascii_case("tuic")
        {
            String::new()
        } else {
            cfg.fingerprint.clone()
        };
        let mut share_pass = password.clone();
        let mut cipher = cfg.ss_method.clone();
        if ib.protocol.eq_ignore_ascii_case("shadowsocks") {
            if cipher.is_empty() {
                cipher = inboundcfg::default_ss_method().to_string();
            }
            if inboundcfg::is_ss2022(&cipher) {
                let ss_pass = secretcrypt::decrypt(&cfg.ss_password)
                    .unwrap_or_else(|_| cfg.ss_password.clone());
                share_pass = inboundcfg::ss2022_share_password(&ss_pass, &password, &ib.id, &cipher);
            }
        }
        nodes.push(SubNode {
            name: share_name(ib),
            protocol: ib.protocol.clone(),
            host,
            port,
            uuid: uuid.clone(),
            username: user.username.trim().to_string(),
            password: share_pass,
            security,
            transport_type: transport,
            path,
            host_header,
            sni,
            flow,
            fingerprint,
            public_key: cfg.reality_public_key.clone(),
            short_id: cfg.reality_short_id.clone(),
            spider_x: cfg.spider_x.clone(),
            service_name,
            alpn: cfg.alpn.clone(),
            mode,
            cipher,
        });
    }
    nodes
}

fn share_flow(
    ib: &Inbound,
    cfg: &inboundcfg::Settings,
    user: &NodeUser,
    transport: &str,
    security: &str,
) -> String {
    if !ib.protocol.trim().eq_ignore_ascii_case("vless") {
        return String::new();
    }
    if transport != "tcp" && transport != "raw" {
        return String::new();
    }
    if security != "tls" && security != "reality" {
        return String::new();
    }
    let flow = if !user.flow.trim().is_empty() {
        user.flow.as_str()
    } else {
        cfg.flow.as_str()
    };
    if ib.core.trim().eq_ignore_ascii_case(CORE_SING_BOX)
        && flow.to_ascii_lowercase().contains("vision")
    {
        return "xtls-rprx-vision".to_string();
    }
    flow.to_string()
}

fn share_transport_fields(
    transport: &str,
    cfg: &inboundcfg::Settings,
) -> (String, String, String, String) {
    match transport {
        "ws" => (cfg.ws_path.clone(), cfg.ws_host.clone(), String::new(), String::new()),
        "grpc" => (String::new(), String::new(), cfg.grpc_service.clone(), String::new()),
        "httpupgrade" => (cfg.http_path.clone(), cfg.http_host.clone(), String::new(), String::new()),
        "xhttp" => (
            cfg.http_path.clone(),
            cfg.http_host.clone(),
            String::new(),
            cfg.http_mode.clone(),
        ),
        _ => (String::new(), String::new(), String::new(), String::new()),
    }
}

fn share_name(ib: &Inbound) -> String {
    let n = ib.name.trim();
    if n.is_empty() {
        ib.id.trim().to_string()
    } else {
        n.to_string()
    }
}

fn share_address(
    ib: &Inbound,
    cfg: &inboundcfg::Settings,
    addrs: &NodeAddr,
    certs: &CertDomainIndex,
) -> Option<(String, i32)> {
    let mut strategy = inboundcfg::normalize_share_strategy(&cfg.share_strategy);
    if cfg.exclude_from_sub {
        strategy = "none";
    }
    if strategy == "none" {
        return None;
    }
    let mut host = match strategy {
        "listen" => ib.listen.trim().to_string(),
        "other" => cfg.public_host.trim().to_string(),
        _ => {
            let mut h = cfg.tls_domain.trim().to_string();
            if h.is_empty() {
                h = certs.domain_for(&ib.node_uuid, &cfg.cert_id);
            }
            if h.is_empty() {
                h = addrs.for_stack(&cfg.stack);
            }
            h
        }
    };
    let port = if cfg.public_port > 0 && cfg.public_port <= 65535 {
        cfg.public_port
    } else {
        ib.port
    };
    host = canonical_share_host(&host);
    if inboundcfg::is_wildcard_listen(&host) || port <= 0 || port > 65535 {
        return None;
    }
    Some((host, port))
}

fn canonical_share_host(raw: &str) -> String {
    let mut host = raw.trim();
    if host.is_empty() {
        return String::new();
    }
    let lower = host.to_ascii_lowercase();
    if lower.starts_with("https://") {
        host = &host[8..];
    } else if lower.starts_with("http://") {
        host = &host[7..];
    }
    if let Some(i) = host.find('/') {
        host = &host[..i];
    }
    host = host.trim();
    if host.starts_with('[') {
        if let Some(end) = host.find(']') {
            if end > 1 {
                host = &host[1..end];
            }
        }
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return ip.to_string();
    }
    if let Some((h, p)) = host.rsplit_once(':') {
        if !h.contains(':') && p.parse::<u16>().is_ok() {
            if let Ok(ip) = h.parse::<IpAddr>() {
                return ip.to_string();
            }
            return h.to_string();
        }
    }
    host.trim_end_matches(':').to_string()
}

fn share_host_port(host: &str, port: i32) -> String {
    let h = canonical_share_host(host);
    if h.contains(':') {
        format!("[{h}]:{port}")
    } else {
        format!("{h}:{port}")
    }
}

// ============================================================================
// Legacy Renderers (Clash YAML / sing-box JSON / V2Ray Base64)
// ============================================================================

pub fn render(format: &str, nodes: &[SubNode], extra: &[String]) -> Result<(String, String), String> {
    match format.trim().to_ascii_lowercase().as_str() {
        "clash" => Ok((render_clash(nodes, extra), "text/yaml; charset=utf-8".to_string())),
        "sing-box" | "singbox" => {
            let body = render_sing_box(nodes, extra)?;
            Ok((body, "application/json; charset=utf-8".to_string()))
        }
        "" | "xray" | "v2ray" | "v2rayn" | "base64" => Ok((
            render_v2ray_base64(nodes, extra),
            "text/plain; charset=utf-8".to_string(),
        )),
        other => Err(format!("unsupported format \"{other}\"")),
    }
}

pub fn render_clash(nodes: &[SubNode], extra: &[String]) -> String {
    let (nodes, rest) = merge_extra_nodes(nodes, extra);
    let mut b = String::from("# Lite-Plus subscription\nproxies:\n");
    for n in &nodes {
        b.push_str(&clash_proxy(n));
    }
    if !rest.is_empty() {
        b.push_str("# extra\n");
        for u in &rest {
            b.push_str("# ");
            b.push_str(u);
            b.push('\n');
        }
    }
    b
}

fn clash_proxy(n: &SubNode) -> String {
    let kind = clash_type(&n.protocol);
    let udp = kind != "http";
    let mut b = format!(
        "  - name: {}\n    type: {}\n    server: {}\n    port: {}\n    udp: {}\n",
        yaml_quote(&n.name),
        kind,
        n.host,
        n.port,
        udp
    );
    match kind {
        "ss" => {
            let cipher = if n.cipher.is_empty() {
                inboundcfg::default_ss_method()
            } else {
                n.cipher.as_str()
            };
            b.push_str(&format!(
                "    cipher: {}\n    password: {}\n",
                cipher,
                yaml_quote(&n.password)
            ));
        }
        "http" | "socks" | "socks5" => {
            let user = share_username(n);
            if !user.is_empty() {
                b.push_str(&format!("    username: {}\n", yaml_quote(&user)));
            }
            b.push_str(&format!("    password: {}\n", yaml_quote(&n.password)));
        }
        "trojan" | "hysteria2" | "anytls" => {
            b.push_str(&format!("    password: {}\n", yaml_quote(&n.password)));
        }
        "tuic" => {
            b.push_str(&format!(
                "    uuid: {}\n    password: {}\n",
                n.uuid,
                yaml_quote(&n.password)
            ));
        }
        _ => {
            b.push_str(&format!("    uuid: {}\n", n.uuid));
            if !n.flow.is_empty() {
                b.push_str(&format!("    flow: {}\n", n.flow));
            }
        }
    }
    if !n.transport_type.is_empty() && n.transport_type != "tcp" {
        let net_name = if n.transport_type == "httpupgrade" {
            "ws"
        } else {
            n.transport_type.as_str()
        };
        b.push_str(&format!("    network: {net_name}\n"));
    }
    let use_tls = n.security == "tls" || n.security == "reality";
    if use_tls {
        b.push_str("    tls: true\n");
        if !n.sni.is_empty() {
            b.push_str(&format!("    servername: {}\n", n.sni));
        }
        if !n.fingerprint.is_empty() {
            b.push_str(&format!("    client-fingerprint: {}\n", n.fingerprint));
        }
        if !n.alpn.is_empty() {
            b.push_str(&format!("    alpn: [{}]\n", n.alpn));
        }
    }
    if n.security == "reality" {
        b.push_str("    reality-opts:\n");
        b.push_str(&format!("      public-key: {}\n", n.public_key));
        b.push_str(&format!("      short-id: {}\n", n.short_id));
    }
    match n.transport_type.as_str() {
        "ws" => {
            b.push_str("    ws-opts:\n");
            b.push_str(&format!("      path: {}\n", or_default(&n.path, "/")));
            if !n.host_header.is_empty() {
                b.push_str("      headers:\n");
                b.push_str(&format!("        Host: {}\n", n.host_header));
            }
        }
        "grpc" => {
            let svc = if n.service_name.is_empty() {
                "gun"
            } else {
                n.service_name.as_str()
            };
            b.push_str("    grpc-opts:\n");
            b.push_str(&format!("      grpc-service-name: {svc}\n"));
        }
        "httpupgrade" => {
            b.push_str("    ws-opts:\n");
            b.push_str(&format!("      path: {}\n", or_default(&n.path, "/")));
            if !n.host_header.is_empty() {
                b.push_str("      headers:\n");
                b.push_str(&format!("        Host: {}\n", n.host_header));
            }
            b.push_str("      v2ray-http-upgrade: true\n");
        }
        "xhttp" => {
            b.push_str("    ws-opts:\n");
            b.push_str(&format!("      path: {}\n", or_default(&n.path, "/")));
            if !n.host_header.is_empty() {
                b.push_str("      headers:\n");
                b.push_str(&format!("        Host: {}\n", n.host_header));
            }
        }
        _ => {}
    }
    b
}

fn yaml_quote(s: &str) -> String {
    let mut b = String::with_capacity(s.len() + 2);
    b.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => b.push_str("\\\\"),
            '"' => b.push_str("\\\""),
            '\n' => b.push_str("\\n"),
            '\r' => b.push_str("\\r"),
            '\t' => b.push_str("\\t"),
            c => b.push(c),
        }
    }
    b.push('"');
    b
}

fn clash_type(p: &str) -> &'static str {
    match p.to_ascii_lowercase().as_str() {
        "vmess" => "vmess",
        "trojan" => "trojan",
        "shadowsocks" | "ss" => "ss",
        "hysteria2" => "hysteria2",
        "tuic" => "tuic",
        "anytls" => "anytls",
        "http" | "https" => "http",
        "socks" | "socks5" => "socks5",
        _ => "vless",
    }
}

fn sing_box_type(p: &str) -> &'static str {
    match p.to_ascii_lowercase().as_str() {
        "vmess" => "vmess",
        "trojan" => "trojan",
        "shadowsocks" | "ss" => "shadowsocks",
        "hysteria2" => "hysteria2",
        "tuic" => "tuic",
        "anytls" => "anytls",
        "http" | "https" => "http",
        "socks" | "socks5" => "socks",
        _ => "vless",
    }
}

pub fn render_sing_box(nodes: &[SubNode], extra: &[String]) -> Result<String, String> {
    let (nodes, _) = merge_extra_nodes(nodes, extra);
    let mut outs: Vec<Value> = Vec::with_capacity(nodes.len());
    for n in &nodes {
        let kind = sing_box_type(&n.protocol);
        let mut item = Map::new();
        item.insert("type".to_string(), json!(kind));
        item.insert("tag".to_string(), json!(n.name));
        item.insert("server".to_string(), json!(n.host));
        item.insert("server_port".to_string(), json!(n.port));
        match kind {
            "shadowsocks" => {
                let method = if n.cipher.is_empty() {
                    inboundcfg::default_ss_method()
                } else {
                    n.cipher.as_str()
                };
                item.insert("method".to_string(), json!(method));
                item.insert("password".to_string(), json!(n.password));
            }
            "http" | "socks" => {
                let user = share_username(n);
                if !user.is_empty() {
                    item.insert("username".to_string(), json!(user));
                }
                if !n.password.is_empty() {
                    item.insert("password".to_string(), json!(n.password));
                }
            }
            "trojan" | "hysteria2" | "anytls" => {
                item.insert("password".to_string(), json!(n.password));
            }
            "tuic" => {
                if !n.uuid.is_empty() {
                    item.insert("uuid".to_string(), json!(n.uuid));
                }
                if !n.password.is_empty() {
                    item.insert("password".to_string(), json!(n.password));
                }
            }
            _ => {
                if !n.uuid.is_empty() {
                    item.insert("uuid".to_string(), json!(n.uuid));
                }
                if !n.password.is_empty() && n.uuid.is_empty() {
                    item.insert("password".to_string(), json!(n.password));
                }
                if !n.flow.is_empty() {
                    item.insert("flow".to_string(), json!(n.flow));
                }
            }
        }
        if let Some(transport) = sing_box_outbound_transport(kind, n) {
            item.insert("transport".to_string(), transport);
        }
        if n.security == "tls" || n.security == "reality" {
            let mut tls = Map::new();
            tls.insert("enabled".to_string(), json!(true));
            if !n.sni.is_empty() {
                tls.insert("server_name".to_string(), json!(n.sni));
            }
            if !n.fingerprint.is_empty() && kind != "hysteria2" && kind != "tuic" {
                tls.insert(
                    "utls".to_string(),
                    json!({"enabled": true, "fingerprint": n.fingerprint}),
                );
            }
            if !n.alpn.is_empty() {
                tls.insert("alpn".to_string(), json!(csv_list(&n.alpn)));
            }
            if n.security == "reality" {
                tls.insert(
                    "reality".to_string(),
                    json!({"enabled": true, "public_key": n.public_key, "short_id": n.short_id}),
                );
            }
            item.insert("tls".to_string(), Value::Object(tls));
        }
        outs.push(Value::Object(item));
    }
    let payload = if outs.is_empty() {
        json!({"outbounds": Value::Null})
    } else {
        json!({"outbounds": outs})
    };
    serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())
}

fn sing_box_outbound_transport(kind: &str, n: &SubNode) -> Option<Value> {
    if matches!(kind, "hysteria2" | "tuic" | "anytls" | "http" | "socks") {
        return None;
    }
    match n.transport_type.to_ascii_lowercase().as_str() {
        "" | "tcp" | "raw" | "quic" => None,
        "ws" | "websocket" => {
            let mut item = Map::new();
            item.insert("type".to_string(), json!("ws"));
            if !n.path.is_empty() {
                item.insert("path".to_string(), json!(n.path));
            }
            if !n.host_header.is_empty() {
                item.insert("headers".to_string(), json!({"Host": n.host_header}));
            }
            Some(Value::Object(item))
        }
        "grpc" => {
            let mut item = Map::new();
            item.insert("type".to_string(), json!("grpc"));
            if !n.service_name.is_empty() {
                item.insert("service_name".to_string(), json!(n.service_name));
            }
            Some(Value::Object(item))
        }
        "httpupgrade" => {
            let mut item = Map::new();
            item.insert("type".to_string(), json!("httpupgrade"));
            if !n.path.is_empty() {
                item.insert("path".to_string(), json!(n.path));
            }
            if !n.host_header.is_empty() {
                item.insert("host".to_string(), json!(n.host_header));
            }
            Some(Value::Object(item))
        }
        other => Some(json!({"type": other})),
    }
}

pub fn render_v2ray_base64(nodes: &[SubNode], extra: &[String]) -> String {
    let mut lines: Vec<String> = Vec::with_capacity(nodes.len() + extra.len());
    for n in nodes {
        let mut scheme = n.protocol.to_ascii_lowercase();
        if scheme == "shadowsocks" {
            scheme = "ss".to_string();
        }
        if scheme == "vmess" {
            let tls_val = if n.security.eq_ignore_ascii_case("none") {
                ""
            } else {
                n.security.as_str()
            };
            let vmess_path = if n.transport_type.eq_ignore_ascii_case("grpc") && n.path.is_empty() {
                n.service_name.as_str()
            } else {
                n.path.as_str()
            };
            let mut obj = Map::new();
            obj.insert("v".to_string(), json!("2"));
            obj.insert("ps".to_string(), json!(n.name));
            obj.insert("add".to_string(), json!(n.host));
            obj.insert("port".to_string(), json!(n.port));
            obj.insert("id".to_string(), json!(n.uuid));
            obj.insert("aid".to_string(), json!(0));
            obj.insert("net".to_string(), json!(n.transport_type));
            obj.insert("type".to_string(), json!("none"));
            obj.insert("host".to_string(), json!(n.host_header));
            obj.insert("path".to_string(), json!(vmess_path));
            obj.insert("tls".to_string(), json!(tls_val));
            obj.insert("sni".to_string(), json!(n.sni));
            obj.insert("fp".to_string(), json!(n.fingerprint));
            if !n.alpn.is_empty() {
                obj.insert("alpn".to_string(), json!(n.alpn));
            }
            let raw = serde_json::to_vec(&obj).unwrap_or_default();
            lines.push(format!("vmess://{}", STANDARD.encode(raw)));
            continue;
        }
        if scheme == "ss" {
            let method = if n.cipher.is_empty() {
                inboundcfg::default_ss_method()
            } else {
                n.cipher.as_str()
            };
            let mut link = format!(
                "ss://{}@{}",
                ss_share_userinfo(method, &n.password),
                share_host_port(&n.host, n.port)
            );
            if !n.name.is_empty() {
                link.push('#');
                link.push_str(&query_escape(&n.name));
            }
            lines.push(link);
            continue;
        }
        if matches!(scheme.as_str(), "http" | "https" | "socks" | "socks5") {
            if scheme == "socks5" {
                scheme = "socks".to_string();
            }
            if scheme == "http" && n.security == "tls" {
                scheme = "https".to_string();
            }
            let user = share_username(n);
            let mut link = format!(
                "{scheme}://{}:{}@{}",
                userinfo_escape(&user),
                userinfo_escape(&n.password),
                share_host_port(&n.host, n.port)
            );
            if !n.name.is_empty() {
                link.push('#');
                link.push_str(&fragment_escape(&n.name));
            }
            lines.push(link);
            continue;
        }
        let mut id = n.uuid.as_str();
        let mut pass = "";
        match scheme.as_str() {
            "trojan" | "anytls" | "hysteria2" => {
                id = if n.password.is_empty() {
                    n.uuid.as_str()
                } else {
                    n.password.as_str()
                };
            }
            "tuic" => {
                pass = n.password.as_str();
            }
            _ => {}
        }
        let user_part = if scheme == "tuic" && !pass.is_empty() {
            format!("{}:{}", userinfo_escape(id), userinfo_escape(pass))
        } else {
            userinfo_escape(id)
        };
        let mut q: BTreeMap<&str, &str> = BTreeMap::new();
        if scheme == "vless" {
            q.insert("encryption", "none");
        }
        if !n.security.is_empty() {
            q.insert("security", &n.security);
        }
        if !matches!(scheme.as_str(), "anytls" | "hysteria2" | "tuic") && !n.transport_type.is_empty() {
            q.insert("type", &n.transport_type);
        }
        if !n.path.is_empty() {
            q.insert("path", &n.path);
        }
        if !n.host_header.is_empty() {
            q.insert("host", &n.host_header);
        }
        if !n.sni.is_empty() {
            q.insert("sni", &n.sni);
        }
        if !n.flow.is_empty() {
            q.insert("flow", &n.flow);
        }
        if !n.fingerprint.is_empty() {
            q.insert("fp", &n.fingerprint);
        }
        if !n.public_key.is_empty() {
            q.insert("pbk", &n.public_key);
        }
        if !n.short_id.is_empty() {
            q.insert("sid", &n.short_id);
        }
        if !n.spider_x.is_empty() {
            q.insert("spx", &n.spider_x);
        }
        if !n.service_name.is_empty() {
            q.insert("serviceName", &n.service_name);
        }
        if !n.alpn.is_empty() {
            q.insert("alpn", &n.alpn);
        }
        if !n.mode.is_empty() {
            q.insert("mode", &n.mode);
        }
        let mut link = format!("{scheme}://{user_part}@{}", share_host_port(&n.host, n.port));
        if !q.is_empty() {
            link.push('?');
            let encoded: Vec<String> = q
                .into_iter()
                .map(|(k, v)| format!("{}={}", query_escape(k), query_escape(v)))
                .collect();
            link.push_str(&encoded.join("&"));
        }
        if !n.name.is_empty() {
            link.push('#');
            link.push_str(&fragment_escape(&n.name));
        }
        lines.push(link);
    }
    lines.extend(extra.iter().cloned());
    STANDARD.encode(lines.join("\n").as_bytes())
}

pub fn decode_share_links(raw_body: &str) -> Vec<String> {
    let mut body = raw_body.trim().to_string();
    if body.is_empty() {
        return Vec::new();
    }
    for decoded in [
        STANDARD.decode(&body).ok(),
        STANDARD_NO_PAD.decode(&body).ok(),
        URL_SAFE.decode(&body).ok(),
    ] {
        if let Some(bytes) = decoded {
            if let Ok(s) = String::from_utf8(bytes) {
                if s.contains("://") {
                    body = s;
                    break;
                }
            }
        }
    }
    let mut out = Vec::new();
    for line in body.split('\n') {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.contains("://") {
            out.push(line.to_string());
        }
    }
    out
}

fn csv_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(String::from)
        .collect()
}

fn or_default<'a>(v: &'a str, fallback: &'a str) -> &'a str {
    if v.trim().is_empty() {
        fallback
    } else {
        v
    }
}

fn share_username(n: &SubNode) -> String {
    if !n.username.trim().is_empty() {
        n.username.trim().to_string()
    } else {
        n.uuid.trim().to_string()
    }
}

fn ss_share_userinfo(method: &str, password: &str) -> String {
    if inboundcfg::is_ss2022(method) {
        format!(
            "{}:{}",
            ss_uri_escape(method, true),
            ss_uri_escape(password, false)
        )
    } else {
        URL_SAFE_NO_PAD.encode(format!("{method}:{password}").as_bytes())
    }
}

fn ss_uri_escape(s: &str, keep_colon: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        let unreserved = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b',' | b';' | b'='
            );
        if unreserved || (keep_colon && b == b':') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn query_escape(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn userinfo_escape(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=')
        {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn fragment_escape(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'_' | b'.' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':' | b'@' | b'/' | b'?'
            )
        {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

// ============================================================================
// Share link parser (1:1 nodemgt/sub/share_parse.go)
// ============================================================================

fn merge_extra_nodes(nodes: &[SubNode], extra: &[String]) -> (Vec<SubNode>, Vec<String>) {
    let mut out = nodes.to_vec();
    let mut rest = Vec::new();
    for line in extra {
        if let Some(n) = node_from_share_link(line) {
            out.push(n);
        } else if !line.trim().is_empty() {
            rest.push(line.clone());
        }
    }
    (out, rest)
}

pub fn node_from_share_link(raw: &str) -> Option<SubNode> {
    let mut line = raw.trim();
    if let Some(i) = line.find(|c| c == ' ' || c == '\t') {
        line = &line[..i];
    }
    if !line.contains("://") {
        return None;
    }
    let lower = line.to_ascii_lowercase();
    if lower.starts_with("vmess://") {
        parse_vmess_share(line)
    } else if lower.starts_with("ss://") {
        parse_shadowsocks_share(line)
    } else {
        parse_uri_share(line)
    }
}

fn parse_uri_share(raw: &str) -> Option<SubNode> {
    let u = reqwest::Url::parse(raw).ok()?;
    let orig_scheme = u.scheme().to_ascii_lowercase();
    let protocol = match orig_scheme.as_str() {
        "hy2" => "hysteria2",
        "https" => "http",
        "socks5" => "socks",
        "vless" | "trojan" | "anytls" | "hysteria2" | "tuic" | "http" | "socks" => {
            orig_scheme.as_str()
        }
        _ => return None,
    };
    let host = u
        .host_str()?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    if host.is_empty() {
        return None;
    }
    let mut port = if protocol == "http" || protocol == "socks" {
        80
    } else {
        443
    };
    if orig_scheme == "https" {
        port = 443;
    }
    if let Some(p) = u.port() {
        if p == 0 {
            return None;
        }
        port = p as i32;
    }
    let q: Vec<(String, String)> = u
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    // Match Go url.Values.Get: exact-case key match, first occurrence wins.
    let first_q = |keys: &[&str]| -> String {
        for k in keys {
            if let Some((_, v)) = q.iter().find(|(qk, _)| qk == k) {
                let trimmed = v.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_string();
                }
            }
        }
        String::new()
    };
    let mut transport = first_q(&["type", "net", "network"]).to_ascii_lowercase();
    if transport.is_empty() {
        transport = "tcp".to_string();
    }
    if transport == "websocket" {
        transport = "ws".to_string();
    }
    let mut security = first_q(&["security", "tls"]).to_ascii_lowercase();
    match security.as_str() {
        "" => {
            security = match protocol {
                "vless" | "http" | "socks" => {
                    if orig_scheme == "https" {
                        "tls".to_string()
                    } else {
                        "none".to_string()
                    }
                }
                _ => "tls".to_string(),
            };
        }
        "1" | "true" => security = "tls".to_string(),
        _ => {}
    }
    let frag = u
        .fragment()
        .map(decode_uri_component)
        .unwrap_or_default();
    let name = if frag.trim().is_empty() {
        host.clone()
    } else {
        frag.trim().to_string()
    };
    let user = decode_uri_component(u.username());
    let pass = u.password().map(decode_uri_component).unwrap_or_default();

    let mut n = SubNode {
        name,
        protocol: protocol.to_string(),
        host,
        port,
        security,
        transport_type: transport,
        path: first_q(&["path"]),
        host_header: first_q(&["host", "authority"]),
        sni: first_q(&["sni", "servername", "peer"]),
        flow: first_q(&["flow"]),
        fingerprint: first_q(&["fp", "fingerprint"]),
        public_key: first_q(&["pbk", "publickey"]),
        short_id: first_q(&["sid", "shortid"]),
        spider_x: first_q(&["spx", "spiderx"]),
        service_name: first_q(&["servicename", "service"]),
        alpn: first_q(&["alpn"]),
        mode: first_q(&["mode"]),
        ..Default::default()
    };
    match protocol {
        "vless" => n.uuid = user,
        "tuic" => {
            n.uuid = user;
            n.password = pass;
        }
        "http" | "socks" => {
            n.username = user.clone();
            n.uuid = user.clone();
            n.password = if pass.is_empty() { user } else { pass };
        }
        _ => {
            n.password = if user.is_empty() { pass } else { user };
        }
    }
    if n.uuid.is_empty() && n.password.is_empty() {
        return None;
    }
    Some(n)
}

fn parse_vmess_share(raw: &str) -> Option<SubNode> {
    let rest = raw
        .strip_prefix("vmess://")
        .or_else(|| raw.get(8..))?;
    let payload = decode_share_base64(rest);
    if payload.is_empty() {
        return None;
    }
    let data: Map<String, Value> = serde_json::from_str(&payload).ok()?;
    let str_val = |keys: &[&str]| -> String {
        for key in keys {
            if let Some(v) = data.get(*key) {
                match v {
                    Value::String(s) if !s.trim().is_empty() => return s.trim().to_string(),
                    Value::Number(num) => return num.to_string(),
                    _ => {}
                }
            }
        }
        String::new()
    };
    let host = str_val(&["add"]);
    let port: i32 = str_val(&["port"]).parse().ok()?;
    if host.is_empty() || port <= 0 || port > 65535 {
        return None;
    }
    let mut net = str_val(&["net", "type"]).to_ascii_lowercase();
    if net.is_empty() {
        net = "tcp".to_string();
    }
    if net == "websocket" {
        net = "ws".to_string();
    }
    let mut security = str_val(&["tls", "security"]).to_ascii_lowercase();
    if security.is_empty() {
        security = "none".to_string();
    }
    let mut name = str_val(&["ps"]);
    if name.is_empty() {
        name = host.clone();
    }
    let uuid = str_val(&["id"]);
    if uuid.is_empty() {
        return None;
    }
    let path = str_val(&["path"]);
    let service_name = if net == "grpc" { path.clone() } else { String::new() };
    Some(SubNode {
        name,
        protocol: "vmess".to_string(),
        host,
        port,
        uuid,
        transport_type: net,
        security,
        sni: str_val(&["sni", "host"]),
        fingerprint: str_val(&["fp"]),
        path,
        host_header: str_val(&["host"]),
        service_name,
        ..Default::default()
    })
}

fn parse_shadowsocks_share(raw: &str) -> Option<SubNode> {
    let mut rest = raw.strip_prefix("ss://").or_else(|| raw.get(5..))?;
    let mut name = String::new();
    if let Some(i) = rest.find('#') {
        name = decode_uri_component(&rest[i + 1..]);
        rest = &rest[..i];
    }
    let (method, password, host_port) = if let Some(at) = rest.rfind('@') {
        let user = decode_uri_component(&rest[..at]);
        let hp = &rest[at + 1..];
        let decoded = if user.contains(':') {
            user
        } else {
            decode_share_base64(&user)
        };
        let split = decoded.find(':')?;
        (
            decoded[..split].to_string(),
            decoded[split + 1..].to_string(),
            hp.to_string(),
        )
    } else {
        let decoded = decode_share_base64(rest);
        let at = decoded.rfind('@')?;
        let user = &decoded[..at];
        let hp = &decoded[at + 1..];
        let colon = user.find(':')?;
        (
            user[..colon].to_string(),
            user[colon + 1..].to_string(),
            hp.to_string(),
        )
    };
    let (host, port) = split_share_host_port(&host_port)?;
    if password.is_empty() {
        return None;
    }
    if name.is_empty() {
        name = host.clone();
    }
    Some(SubNode {
        name,
        protocol: "shadowsocks".to_string(),
        host,
        port,
        password,
        cipher: method,
        transport_type: "tcp".to_string(),
        security: "none".to_string(),
        ..Default::default()
    })
}

fn split_share_host_port(raw: &str) -> Option<(String, i32)> {
    let hp = raw.trim();
    if hp.starts_with('[') {
        if let Some(end) = hp.find("]:") {
            let host = &hp[1..end];
            let port: i32 = hp[end + 2..].parse().ok()?;
            if !host.is_empty() && (1..=65535).contains(&port) {
                return Some((host.to_string(), port));
            }
        }
        return None;
    }
    let colon = hp.rfind(':')?;
    if colon < 1 {
        return None;
    }
    let port: i32 = hp[colon + 1..].parse().ok()?;
    if !(1..=65535).contains(&port) {
        return None;
    }
    let host = hp[..colon].trim_matches(|c| c == '[' || c == ']');
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port))
}

fn decode_uri_component(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| raw.to_string())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_share_base64(raw: &str) -> String {
    let raw = raw.trim();
    if raw.is_empty() {
        return String::new();
    }
    for decoded in [
        STANDARD.decode(raw).ok(),
        STANDARD_NO_PAD.decode(raw).ok(),
        URL_SAFE.decode(raw).ok(),
        URL_SAFE_NO_PAD.decode(raw).ok(),
    ] {
        if let Some(b) = decoded {
            if let Ok(s) = String::from_utf8(b) {
                return s;
            }
        }
    }
    String::new()
}

// ============================================================================
// Extra link expansion with SSRF guard + cache + singleflight (1:1 expand.go)
// ============================================================================

const EXTRA_FETCH_TIMEOUT: Duration = Duration::from_secs(6);
const EXTRA_FETCH_MAX_BODY: usize = 2 << 20;
const EXTRA_FETCH_CACHE_TTL: Duration = Duration::from_secs(5 * 60);
const EXTRA_FETCH_NEG_CACHE_TTL: Duration = Duration::from_secs(30);
const EXTRA_CACHE_MAX_ENTRIES: usize = 512;

static ALLOW_LOOPBACK_FOR_TEST: AtomicBool = AtomicBool::new(false);

pub fn set_allow_loopback_for_test(allow: bool) {
    ALLOW_LOOPBACK_FOR_TEST.store(allow, Ordering::SeqCst);
}

static BLOCKED_FETCH_PREFIXES: LazyLock<Vec<IpNet>> = LazyLock::new(|| {
    [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "100::/64",
        "2001::/32",
        "2001:db8::/32",
        "2002::/16",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    ]
    .iter()
    .map(|s| s.parse::<IpNet>().expect("valid CIDR"))
    .collect()
});

#[derive(Debug, Clone)]
pub struct FetchStatus {
    pub id: String,
    pub at: DateTime<Utc>,
    pub err: String,
}

#[derive(Clone)]
struct ExtraCacheEntry {
    until: Option<Instant>,
    neg_until: Option<Instant>,
    last_err: String,
    links: Vec<String>,
}

static EXTRA_CACHE: LazyLock<Mutex<HashMap<String, ExtraCacheEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static EXTRA_INFLIGHT: LazyLock<Mutex<HashMap<String, watch::Sender<bool>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn clear_extra_cache() {
    if let Ok(mut g) = EXTRA_CACHE.lock() {
        g.clear();
    }
}

fn is_blocked_fetch_addr(addr: IpAddr) -> bool {
    let unmapped = match addr {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    };
    if ALLOW_LOOPBACK_FOR_TEST.load(Ordering::SeqCst) && unmapped.is_loopback() {
        return false;
    }
    if unmapped.is_loopback() || unmapped.is_multicast() || unmapped.is_unspecified() {
        return true;
    }
    match unmapped {
        IpAddr::V4(v4) => {
            if v4.is_private() || v4.is_link_local() {
                return true;
            }
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            if (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80 {
                return true;
            }
        }
    }
    BLOCKED_FETCH_PREFIXES.iter().any(|p| p.contains(&unmapped))
}

fn guard_fetch_url(u: &reqwest::Url) -> Result<(), String> {
    match u.scheme().to_ascii_lowercase().as_str() {
        "http" | "https" => {}
        _ => return Err("unsupported scheme".to_string()),
    }
    let host = u
        .host_str()
        .unwrap_or("")
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    if host.is_empty() {
        return Err("empty host".to_string());
    }
    if !ALLOW_LOOPBACK_FOR_TEST.load(Ordering::SeqCst)
        && (host == "localhost" || host.ends_with(".localhost"))
    {
        return Err("private or reserved fetch address is blocked".to_string());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_blocked_fetch_addr(ip) {
            return Err("private or reserved fetch address is blocked".to_string());
        }
    }
    Ok(())
}

fn looks_like_http(raw: &str) -> bool {
    reqwest::Url::parse(raw.trim())
        .map(|u| matches!(u.scheme().to_ascii_lowercase().as_str(), "http" | "https"))
        .unwrap_or(false)
}

pub async fn expand_extras(
    links: &[UserExtraLink],
    extra_urls: &str,
    at: Option<DateTime<Utc>>,
) -> (Vec<String>, Vec<FetchStatus>) {
    let at = at.unwrap_or_else(Utc::now);
    let mut out = Vec::new();
    let mut status = Vec::new();
    for row in links {
        if !row.enabled {
            continue;
        }
        if let Some(exp) = row.expires_at {
            if exp <= at {
                continue;
            }
        }
        let value = row.value.trim();
        if value.is_empty() {
            continue;
        }
        let kind = row.kind.trim().to_ascii_lowercase();
        if kind == EXTRA_LINK_KIND_SUBSCRIPTION
            || (looks_like_http(value) && kind != EXTRA_LINK_KIND_LINK)
        {
            let (fetched, fetch_err) = fetch_remote_share_links(value).await;
            status.push(FetchStatus {
                id: row.id.clone(),
                at,
                err: fetch_err,
            });
            for link in fetched {
                out.push(apply_name_prefix(&link, &row.name_prefix));
            }
            continue;
        }
        out.push(apply_remark_to_link(value, &row.remark));
    }
    for line in parse_extra_urls(extra_urls) {
        if looks_like_http(&line) {
            let (fetched, _) = fetch_remote_share_links(&line).await;
            out.extend(fetched);
            continue;
        }
        out.push(line);
    }
    (out, status)
}

fn check_cache(key: &str) -> Option<(Vec<String>, String)> {
    let now = Instant::now();
    let g = EXTRA_CACHE.lock().unwrap();
    if let Some(hit) = g.get(key) {
        if hit.until.map(|t| now < t).unwrap_or(false) {
            return Some((hit.links.clone(), String::new()));
        }
        if hit.neg_until.map(|t| now < t).unwrap_or(false) {
            return Some((hit.links.clone(), hit.last_err.clone()));
        }
    }
    None
}

fn evict_extra_cache_locked(items: &mut HashMap<String, ExtraCacheEntry>, now: Instant) {
    items.retain(|_, v| {
        v.until.map(|t| now < t).unwrap_or(false) || v.neg_until.map(|t| now < t).unwrap_or(false)
    });
    while items.len() >= EXTRA_CACHE_MAX_ENTRIES {
        let oldest = items
            .iter()
            .map(|(k, v)| {
                let exp = match (v.until, v.neg_until) {
                    (Some(a), Some(b)) => a.max(b),
                    (Some(a), None) => a,
                    (None, Some(b)) => b,
                    (None, None) => now,
                };
                (k.clone(), exp)
            })
            .min_by_key(|(_, exp)| *exp)
            .map(|(k, _)| k);
        match oldest {
            Some(k) => {
                items.remove(&k);
            }
            None => break,
        }
    }
}

fn cached_or_error(key: &str, err_msg: String) -> (Vec<String>, String) {
    let now = Instant::now();
    let mut g = EXTRA_CACHE.lock().unwrap();
    evict_extra_cache_locked(&mut g, now);
    let stale_links = g
        .get(key)
        .filter(|h| !h.links.is_empty())
        .map(|h| h.links.clone())
        .unwrap_or_default();
    g.insert(
        key.to_string(),
        ExtraCacheEntry {
            until: None,
            neg_until: Some(now + EXTRA_FETCH_NEG_CACHE_TTL),
            last_err: err_msg.clone(),
            links: stale_links.clone(),
        },
    );
    (stale_links, err_msg)
}

async fn fetch_remote_share_links(raw: &str) -> (Vec<String>, String) {
    let u = match reqwest::Url::parse(raw.trim()) {
        Ok(u) => u,
        Err(e) => return (Vec::new(), e.to_string()),
    };
    if let Err(e) = guard_fetch_url(&u) {
        return (Vec::new(), e);
    }
    let key = u.to_string();
    if let Some(hit) = check_cache(&key) {
        return hit;
    }

    // Singleflight deduplication (level-triggered watch prevents lost wakeups)
    loop {
        let existing_rx = {
            let mut inflight = EXTRA_INFLIGHT.lock().unwrap();
            if let Some(tx) = inflight.get(&key) {
                Some(tx.subscribe())
            } else {
                let (tx, _rx) = watch::channel(false);
                inflight.insert(key.clone(), tx);
                None
            }
        };
        if let Some(mut rx) = existing_rx {
            let _ = rx.wait_for(|&done| done).await;
            if let Some(hit) = check_cache(&key) {
                return hit;
            }
            continue;
        }
        struct InflightGuard(String);
        impl Drop for InflightGuard {
            fn drop(&mut self) {
                if let Ok(mut g) = EXTRA_INFLIGHT.lock() {
                    if let Some(tx) = g.remove(&self.0) {
                        let _ = tx.send(true);
                    }
                }
            }
        }
        let _guard = InflightGuard(key.clone());
        return do_fetch_remote_share_links(&key).await;
    }
}

async fn do_fetch_remote_share_links(key: &str) -> (Vec<String>, String) {
    if let Some(hit) = check_cache(key) {
        return hit;
    }
    let mut current_url = match reqwest::Url::parse(key) {
        Ok(u) => u,
        Err(e) => return (Vec::new(), e.to_string()),
    };

    for hops in 0..=3 {
        if let Err(e) = guard_fetch_url(&current_url) {
            return cached_or_error(key, e);
        }
        let host = current_url
            .host_str()
            .unwrap_or("")
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        let port = current_url.port_or_known_default().unwrap_or(80);
        let addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
            if is_blocked_fetch_addr(ip) {
                return cached_or_error(
                    key,
                    "private or reserved fetch address is blocked".to_string(),
                );
            }
            vec![SocketAddr::new(ip, port)]
        } else {
            let resolved = match tokio::time::timeout(
                EXTRA_FETCH_TIMEOUT,
                tokio::net::lookup_host((host.as_str(), port)),
            )
            .await
            {
                Ok(Ok(iter)) => iter.collect::<Vec<_>>(),
                Ok(Err(e)) => return cached_or_error(key, e.to_string()),
                Err(_) => return cached_or_error(key, "dns lookup timed out".to_string()),
            };
            if resolved.is_empty() {
                return cached_or_error(
                    key,
                    "private or reserved fetch address is blocked".to_string(),
                );
            }
            for sa in &resolved {
                if is_blocked_fetch_addr(sa.ip()) {
                    return cached_or_error(
                        key,
                        "private or reserved fetch address is blocked".to_string(),
                    );
                }
            }
            resolved
        };

        let mut builder = reqwest::Client::builder()
            .timeout(EXTRA_FETCH_TIMEOUT)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none());
        if host.parse::<IpAddr>().is_err() {
            builder = builder.resolve_to_addrs(&host, &addrs);
        }
        let client = match builder.build() {
            Ok(c) => c,
            Err(e) => return cached_or_error(key, e.to_string()),
        };
        let resp = match client
            .get(current_url.clone())
            .header(reqwest::header::USER_AGENT, "Lite-Plus")
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => return cached_or_error(key, e.to_string()),
        };
        if resp.status().is_redirection() {
            if hops >= 3 {
                return cached_or_error(key, "too many redirects".to_string());
            }
            let Some(loc) = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
            else {
                return cached_or_error(key, format!("status {}", resp.status().as_u16()));
            };
            match current_url.join(loc) {
                Ok(next) => {
                    current_url = next;
                    continue;
                }
                Err(e) => return cached_or_error(key, e.to_string()),
            }
        }
        if !resp.status().is_success() {
            return cached_or_error(key, format!("status {}", resp.status().as_u16()));
        }
        if resp
            .content_length()
            .map(|l| l as usize > EXTRA_FETCH_MAX_BODY)
            .unwrap_or(false)
        {
            return cached_or_error(key, "response too large".to_string());
        }
        let mut body = Vec::new();
        let mut resp = resp;
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    if body.len() + chunk.len() > EXTRA_FETCH_MAX_BODY {
                        return cached_or_error(key, "response too large".to_string());
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(e) => return cached_or_error(key, e.to_string()),
            }
        }
        let text = String::from_utf8_lossy(&body);
        let mut links = decode_share_links(&text);
        if links.is_empty() {
            if let Ok(decoded) = STANDARD.decode(text.trim()) {
                if let Ok(s) = String::from_utf8(decoded) {
                    links = decode_share_links(&s);
                }
            }
        }
        let now = Instant::now();
        let mut g = EXTRA_CACHE.lock().unwrap();
        evict_extra_cache_locked(&mut g, now);
        g.insert(
            key.to_string(),
            ExtraCacheEntry {
                until: Some(now + EXTRA_FETCH_CACHE_TTL),
                neg_until: None,
                last_err: String::new(),
                links: links.clone(),
            },
        );
        return (links, String::new());
    }
    cached_or_error(key, "too many redirects".to_string())
}

fn apply_remark_to_link(link: &str, remark: &str) -> String {
    let link = link.trim();
    let remark = remark.trim();
    if link.is_empty() || remark.is_empty() {
        return link.to_string();
    }
    if link.to_ascii_lowercase().starts_with("vmess://") {
        return apply_vmess_name(link, |_| remark.to_string());
    }
    if let Ok(mut u) = reqwest::Url::parse(link) {
        u.set_fragment(Some(remark));
        return u.to_string();
    }
    link.to_string()
}

fn apply_name_prefix(link: &str, prefix: &str) -> String {
    let prefix = prefix.trim();
    if prefix.is_empty() {
        return link.to_string();
    }
    if link.to_ascii_lowercase().starts_with("vmess://") {
        return apply_vmess_name(link, |name| format!("{prefix}{name}"));
    }
    if let Ok(mut u) = reqwest::Url::parse(link) {
        let cur = u
            .fragment()
            .map(decode_uri_component)
            .unwrap_or_default();
        u.set_fragment(Some(&format!("{prefix}{cur}")));
        return u.to_string();
    }
    link.to_string()
}

fn apply_vmess_name<F: FnOnce(&str) -> String>(link: &str, next: F) -> String {
    let raw = link.get(8..).unwrap_or("").trim();
    if raw.is_empty() {
        return link.to_string();
    }
    let decoded = STANDARD
        .decode(raw)
        .or_else(|_| STANDARD_NO_PAD.decode(raw))
        .or_else(|_| URL_SAFE.decode(raw));
    let Ok(bytes) = decoded else {
        return link.to_string();
    };
    let Ok(mut obj) = serde_json::from_slice::<Map<String, Value>>(&bytes) else {
        return link.to_string();
    };
    let name = obj
        .get("ps")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    obj.insert("ps".to_string(), Value::String(next(&name)));
    let Ok(out) = serde_json::to_vec(&obj) else {
        return link.to_string();
    };
    format!("vmess://{}", STANDARD.encode(out))
}
