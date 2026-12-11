use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Map, Value};
use tokio::sync::Semaphore;

use crate::database::auditlog;
use crate::database::models::McpLease;
use crate::nodemgt::control::OutboundProbeResult;
use crate::nodemgt::models::*;
use crate::nodemgt::store::chain::{ChainUpsert, ChainView};
use crate::nodemgt::store::nodemgt_audit_payload;

use super::{parse_target_uuids, McpService};

const MCP_MASKED_SECRET: &str = "********";
const MAX_CONCURRENT_MCP_CHAIN_HOP_PROBES: usize = 8;

fn is_mcp_secret_key(key: &str) -> bool {
    matches!(
        key.trim().to_ascii_lowercase().as_str(),
        "password"
            | "ss_password"
            | "pass"
            | "private_key"
            | "reality_private_key"
            | "key_pem"
            | "token"
            | "secret"
            | "cf_api_token"
    )
}

fn mask_mcp_json_value(v: Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, val) in map {
                if is_mcp_secret_key(&k) {
                    if let Value::String(ref s) = val {
                        if !s.trim().is_empty() {
                            out.insert(k, Value::String(MCP_MASKED_SECRET.to_string()));
                            continue;
                        }
                    }
                    out.insert(k, val);
                } else {
                    out.insert(k, mask_mcp_json_value(val));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.into_iter().map(mask_mcp_json_value).collect()),
        other => other,
    }
}

fn mask_mcp_json_string(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return raw.to_string();
    }
    let Ok(parsed) = serde_json::from_str::<Value>(trimmed) else {
        return raw.to_string();
    };
    let masked = mask_mcp_json_value(parsed);
    serde_json::to_string(&masked).unwrap_or_else(|_| raw.to_string())
}

fn redact_mcp_inbound(mut row: Inbound) -> Inbound {
    row.settings_json = mask_mcp_json_string(&row.settings_json);
    row.stream_json = mask_mcp_json_string(&row.stream_json);
    row
}

fn redact_mcp_outbound(mut row: Outbound) -> Outbound {
    row.settings_json = mask_mcp_json_string(&row.settings_json);
    row
}

fn redact_mcp_cert(mut row: Certificate) -> Certificate {
    row.chain_pem.clear();
    row
}

fn redact_mcp_subscription(mut row: Subscription) -> Subscription {
    if !row.token.trim().is_empty() {
        row.token = MCP_MASKED_SECRET.to_string();
    }
    row
}

fn redact_mcp_delivery(cmds: &[ControlCommand]) -> Vec<Value> {
    cmds.iter()
        .map(|cmd| {
            json!({
                "operation_id": cmd.operation_id,
                "node_uuid": cmd.node_uuid,
                "kind": cmd.kind,
                "status": cmd.status,
                "attempts": cmd.attempts,
                "last_error": cmd.last_error,
                "acked_at": cmd.acked_at,
                "created_at": cmd.created_at,
                "updated_at": cmd.updated_at,
            })
        })
        .collect()
}

pub fn nodemgt_tool_descriptors() -> Vec<Value> {
    let s = |desc: &str, kind: &str| json!({"type": kind, "description": desc});
    let node_uuid = s("Target node UUID (must be authorized by this MCP lease)", "string");
    let id = s("Resource ID", "string");
    let obj = |props: Value, req: &[&str]| -> Value {
        let mut m = Map::new();
        m.insert("type".to_string(), json!("object"));
        m.insert("additionalProperties".to_string(), json!(false));
        m.insert("properties".to_string(), props);
        if !req.is_empty() {
            m.insert("required".to_string(), json!(req));
        }
        Value::Object(m)
    };
    let t = |name: &str, desc: &str, schema: Value| {
        json!({
            "name": name,
            "description": desc,
            "inputSchema": schema,
        })
    };
    vec![
        t(
            "nodemgt_overview",
            "Read nodemgt summary (inbounds, outbounds, routes, chains, certs, delivery status) for authorized nodes",
            obj(json!({"node_uuid": node_uuid}), &[]),
        ),
        t(
            "nodemgt_inbounds",
            "Manage nodemgt inbounds on authorized nodes (list, upsert, delete)",
            obj(
                json!({
                    "action": s("list | upsert | delete", "string"),
                    "id": id,
                    "node_uuid": node_uuid,
                    "core": s("xray | sing-box", "string"),
                    "name": s("Inbound name", "string"),
                    "protocol": s("Protocol (vless, vmess, trojan, shadowsocks, hysteria2, tuic, anytls, socks, http)", "string"),
                    "listen": s("Listen address (default 0.0.0.0)", "string"),
                    "port": s("Listen port (1-65535)", "integer"),
                    "settings_json": s("JSON string of inbound settings", "string"),
                    "stream_json": s("JSON string of stream/transport settings", "string"),
                    "enabled": s("Whether the inbound is enabled", "boolean"),
                }),
                &["action"],
            ),
        ),
        t(
            "nodemgt_outbounds",
            "Manage nodemgt outbounds on authorized nodes (list, upsert, delete, test)",
            obj(
                json!({
                    "action": s("list | upsert | delete | test", "string"),
                    "id": id,
                    "node_uuid": node_uuid,
                    "core": s("xray | sing-box (optional for generic protocols)", "string"),
                    "name": s("Outbound tag/name", "string"),
                    "protocol": s("Protocol (freedom, blackhole, vless, vmess, trojan, shadowsocks, hysteria2, tuic, anytls, socks, http)", "string"),
                    "settings_json": s("JSON string of outbound settings", "string"),
                    "enabled": s("Whether the outbound is enabled", "boolean"),
                }),
                &["action"],
            ),
        ),
        t(
            "nodemgt_routes",
            "Manage nodemgt routing rules on authorized nodes (list, upsert, delete)",
            obj(
                json!({
                    "action": s("list | upsert | delete", "string"),
                    "id": id,
                    "node_uuid": node_uuid,
                    "name": s("Route name", "string"),
                    "priority": s("Route priority (lower runs first)", "integer"),
                    "rule_json": s("JSON string of route match/target rule", "string"),
                    "enabled": s("Whether the route is enabled", "boolean"),
                }),
                &["action"],
            ),
        ),
        t(
            "nodemgt_chains",
            "Manage nodemgt forwarding chains across authorized nodes (list, upsert, delete, test)",
            obj(
                json!({
                    "action": s("list | upsert | delete | test", "string"),
                    "id": id,
                    "node_uuid": node_uuid,
                    "name": s("Chain name", "string"),
                    "strategy": s("none | failover | urltest", "string"),
                    "backup_direct": s("Use direct as backup for failover", "boolean"),
                    "fallback_direct": s("Fallback to direct when all landings fail", "boolean"),
                    "source_inbound_ids": {"type": "array", "items": {"type": "string"}, "description": "Source inbound IDs"},
                    "landing_inbound_ids": {"type": "array", "items": {"type": "string"}, "description": "Landing inbound IDs"},
                    "enabled": s("Whether the chain is enabled", "boolean"),
                }),
                &["action"],
            ),
        ),
        t(
            "nodemgt_users",
            "Manage global nodemgt users (list, upsert, delete, set_status, clear_ips; requires all-nodes MCP lease)",
            obj(
                json!({
                    "action": s("list | upsert | delete | set_status | clear_ips", "string"),
                    "id": id,
                    "node_uuid": node_uuid,
                    "username": s("Username", "string"),
                    "display_name": s("Display name", "string"),
                    "status": s("active | disabled | expired", "string"),
                    "quota_bytes": s("Traffic quota in bytes (0 = unlimited)", "integer"),
                    "rate_limit_bps": s("Rate limit in bytes/sec (0 = unlimited)", "integer"),
                    "device_limit": s("Max unique online IPs (0 = unlimited)", "integer"),
                }),
                &["action"],
            ),
        ),
        t(
            "nodemgt_plans",
            "Manage nodemgt plans (list, upsert, delete; requires all-nodes MCP lease)",
            obj(
                json!({
                    "action": s("list | upsert | delete", "string"),
                    "id": id,
                    "name": s("Plan name", "string"),
                    "traffic_bytes": s("Traffic allowance in bytes", "integer"),
                    "duration_days": s("Duration in days", "integer"),
                    "rate_limit_bps": s("Rate limit in bytes/sec", "integer"),
                    "device_limit": s("Max unique online IPs", "integer"),
                }),
                &["action"],
            ),
        ),
        t(
            "nodemgt_subscriptions",
            "Manage nodemgt subscriptions (list, upsert, delete; requires all-nodes MCP lease)",
            obj(
                json!({
                    "action": s("list | upsert | delete", "string"),
                    "id": id,
                    "user_id": s("Node user ID", "string"),
                    "format": s("Subscription format (xray, sing-box, clash, v2ray)", "string"),
                    "auto_detect": s("Auto-detect client format from User-Agent", "boolean"),
                    "enabled": s("Whether the subscription is enabled", "boolean"),
                }),
                &["action"],
            ),
        ),
        t(
            "nodemgt_certs",
            "List or delete nodemgt certificates on authorized nodes (list, delete)",
            obj(
                json!({
                    "action": s("list | delete", "string"),
                    "id": id,
                    "node_uuid": node_uuid,
                }),
                &["action"],
            ),
        ),
        t(
            "nodemgt_sync",
            "Push pending nodemgt config to authorized nodes or inspect latest delivery status",
            obj(
                json!({
                    "action": s("sync | status (default sync)", "string"),
                    "node_uuid": node_uuid,
                }),
                &[],
            ),
        ),
    ]
}

pub fn is_nodemgt_tool(name: &str) -> bool {
    name.starts_with("nodemgt_")
}

fn str_arg(args: &Map<String, Value>, key: &str) -> String {
    args.get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn string_slice_arg(args: &Map<String, Value>, key: &str) -> Vec<String> {
    let Some(Value::Array(arr)) = args.get(key) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

fn bool_ptr_arg(args: &Map<String, Value>, key: &str) -> Option<bool> {
    args.get(key).and_then(Value::as_bool)
}

fn int64_arg(args: &Map<String, Value>, key: &str) -> i64 {
    match args.get(key) {
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f as i64))
            .unwrap_or(0),
        _ => 0,
    }
}

fn mcp_nodemgt_actor(lease: &McpLease) -> String {
    format!("mcp:{}", lease.id.trim())
}

fn mcp_authorized_node_set(lease: &McpLease) -> Option<HashSet<String>> {
    if lease.all_nodes {
        return None;
    }
    Some(parse_target_uuids(&lease.target_uuids).into_iter().collect())
}

fn mcp_node_allowed(lease: &McpLease, allowed: Option<&HashSet<String>>, node_uuid: &str) -> bool {
    if lease.all_nodes {
        return true;
    }
    allowed
        .map(|s| s.contains(node_uuid.trim()))
        .unwrap_or(false)
}

fn mcp_chain_authorized(
    lease: &McpLease,
    allowed: Option<&HashSet<String>>,
    view: &ChainView,
) -> bool {
    if lease.all_nodes {
        return true;
    }
    for s in &view.sources {
        if !mcp_node_allowed(lease, allowed, &s.source_node_uuid) {
            return false;
        }
    }
    for l in &view.landings {
        if !mcp_node_allowed(lease, allowed, &l.landing_node_uuid) {
            return false;
        }
    }
    !view.sources.is_empty() || !view.landings.is_empty()
}

fn mcp_require_all_nodes(lease: &McpLease) -> Result<(), String> {
    if !lease.all_nodes {
        return Err("this nodemgt operation requires an all-nodes MCP authorization".to_string());
    }
    Ok(())
}

impl McpService {
    pub(crate) async fn call_nodemgt_tool(
        &self,
        lease: &McpLease,
        name: &str,
        args: &Map<String, Value>,
        client_ip: &str,
    ) -> Result<Value, String> {
        match name {
            "nodemgt_overview" => self.mcp_nodemgt_overview(lease, &str_arg(args, "node_uuid")),
            "nodemgt_inbounds" => self.mcp_nodemgt_inbounds(lease, args, client_ip),
            "nodemgt_outbounds" => self.mcp_nodemgt_outbounds(lease, args, client_ip).await,
            "nodemgt_routes" => self.mcp_nodemgt_routes(lease, args, client_ip),
            "nodemgt_chains" => self.mcp_nodemgt_chains(lease, args, client_ip).await,
            "nodemgt_users" => self.mcp_nodemgt_users(lease, args, client_ip),
            "nodemgt_plans" => self.mcp_nodemgt_plans(lease, args, client_ip),
            "nodemgt_subscriptions" => self.mcp_nodemgt_subscriptions(lease, args, client_ip),
            "nodemgt_certs" => self.mcp_nodemgt_certs(lease, args, client_ip),
            "nodemgt_sync" => self.mcp_nodemgt_sync(lease, args, client_ip),
            _ => Err("unknown tool".to_string()),
        }
    }

    fn mcp_nodemgt_audit(
        &self,
        client_ip: &str,
        lease: &McpLease,
        action: &str,
        target: &str,
        detail: &str,
    ) {
        let (key, params) = nodemgt_audit_payload(action, target, detail);
        auditlog::event(
            &self.db,
            client_ip,
            &mcp_nodemgt_actor(lease),
            "nodemgt",
            key,
            Some(&params),
        );
    }

    fn mcp_require_node(&self, lease: &McpLease, node_uuid: &str) -> Result<(), String> {
        let uuid = node_uuid.trim();
        if uuid.is_empty() {
            return Err("node_uuid is required".to_string());
        }
        let _ = self.require_authorized_node(lease, uuid)?;
        Ok(())
    }

    fn mcp_push_node_config(&self, node_uuid: &str) -> Result<String, String> {
        let uuid = node_uuid.trim();
        if uuid.is_empty() {
            return Ok(String::new());
        }
        let op_id = self
            .nodemgt_control
            .enqueue_apply_config_op(uuid)
            .map_err(|e| e.to_string())?;
        let _ = self.nodemgt_control.push_pending(uuid);
        Ok(op_id)
    }

    fn mcp_nodemgt_overview(&self, lease: &McpLease, node_uuid: &str) -> Result<Value, String> {
        let node_uuid = node_uuid.trim();
        if !node_uuid.is_empty() {
            self.mcp_require_node(lease, node_uuid)?;
        }
        let allowed = mcp_authorized_node_set(lease);
        let st = &self.nodemgt_store;

        let inbounds: Vec<Inbound> = st
            .list_inbounds(node_uuid)
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter(|r| mcp_node_allowed(lease, allowed.as_ref(), &r.node_uuid))
            .map(redact_mcp_inbound)
            .collect();
        let outbounds: Vec<Outbound> = st
            .list_outbounds(node_uuid)
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter(|r| mcp_node_allowed(lease, allowed.as_ref(), &r.node_uuid))
            .map(redact_mcp_outbound)
            .collect();
        let routes: Vec<Route> = st
            .list_routes(node_uuid)
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter(|r| mcp_node_allowed(lease, allowed.as_ref(), &r.node_uuid))
            .collect();
        let chains: Vec<ChainView> = st
            .list_chain_views(node_uuid)
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter(|ch| mcp_chain_authorized(lease, allowed.as_ref(), ch))
            .collect();
        let certs: Vec<Certificate> = st
            .list_certs(node_uuid)
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter(|r| mcp_node_allowed(lease, allowed.as_ref(), &r.node_uuid))
            .map(redact_mcp_cert)
            .collect();
        let cmds: Vec<ControlCommand> = st
            .latest_commands()
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter(|r| {
                (node_uuid.is_empty() || r.node_uuid == node_uuid)
                    && mcp_node_allowed(lease, allowed.as_ref(), &r.node_uuid)
            })
            .collect();

        Ok(json!({
            "inbounds": inbounds,
            "outbounds": outbounds,
            "routes": routes,
            "chains": chains,
            "certs": certs,
            "delivery": redact_mcp_delivery(&cmds),
        }))
    }

    fn mcp_nodemgt_inbounds(
        &self,
        lease: &McpLease,
        args: &Map<String, Value>,
        client_ip: &str,
    ) -> Result<Value, String> {
        let st = &self.nodemgt_store;
        match str_arg(args, "action").trim().to_ascii_lowercase().as_str() {
            "list" => {
                let node_uuid = str_arg(args, "node_uuid");
                let node_uuid = node_uuid.trim();
                if !node_uuid.is_empty() {
                    self.mcp_require_node(lease, node_uuid)?;
                }
                let allowed = mcp_authorized_node_set(lease);
                let out: Vec<Inbound> = st
                    .list_inbounds(node_uuid)
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .filter(|r| mcp_node_allowed(lease, allowed.as_ref(), &r.node_uuid))
                    .map(redact_mcp_inbound)
                    .collect();
                Ok(json!({"inbounds": out}))
            }
            "upsert" => {
                let id = str_arg(args, "id");
                let id = id.trim();
                let mut row = if !id.is_empty() {
                    let ex = st.get_inbound(id).map_err(|e| e.to_string())?;
                    self.mcp_require_node(lease, &ex.node_uuid)?;
                    ex
                } else {
                    Inbound::default()
                };
                let nu = str_arg(args, "node_uuid");
                if !nu.trim().is_empty() {
                    self.mcp_require_node(lease, nu.trim())?;
                    row.node_uuid = nu.trim().to_string();
                }
                if row.node_uuid.is_empty() {
                    return Err("node_uuid is required".to_string());
                }
                if let Some(v) = args.get("core").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                    row.core = v.to_string();
                }
                if let Some(v) = args.get("name").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                    row.name = v.to_string();
                }
                if let Some(v) = args.get("protocol").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                    row.protocol = v.to_string();
                }
                if let Some(v) = args.get("listen").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                    row.listen = v.to_string();
                }
                if row.listen.is_empty() {
                    row.listen = "0.0.0.0".to_string();
                }
                let port = int64_arg(args, "port") as i32;
                if port > 0 {
                    row.port = port;
                }
                if let Some(v) = args.get("settings_json").and_then(Value::as_str) {
                    row.settings_json = v.to_string();
                }
                if let Some(v) = args.get("stream_json").and_then(Value::as_str) {
                    row.stream_json = v.to_string();
                }
                if let Some(b) = bool_ptr_arg(args, "enabled") {
                    row.enabled = b;
                } else if id.is_empty() {
                    row.enabled = true;
                }
                st.upsert_inbound(&mut row).map_err(|e| e.to_string())?;
                let op_id = self.mcp_push_node_config(&row.node_uuid).unwrap_or_default();
                self.mcp_nodemgt_audit(client_ip, lease, "inbound.upsert", &row.name, &row.node_uuid);
                Ok(json!({"inbound": redact_mcp_inbound(row), "operation_id": op_id}))
            }
            "delete" => {
                let id = str_arg(args, "id");
                let id = id.trim();
                if id.is_empty() {
                    return Err("id is required".to_string());
                }
                let ex = st.get_inbound(id).map_err(|e| e.to_string())?;
                self.mcp_require_node(lease, &ex.node_uuid)?;
                st.delete_inbound(id).map_err(|e| e.to_string())?;
                let op_id = self.mcp_push_node_config(&ex.node_uuid).unwrap_or_default();
                self.mcp_nodemgt_audit(client_ip, lease, "inbound.delete", &ex.name, &ex.node_uuid);
                Ok(json!({"deleted": true, "id": id, "operation_id": op_id}))
            }
            _ => Err("action must be list, upsert, or delete".to_string()),
        }
    }

    async fn mcp_nodemgt_outbounds(
        &self,
        lease: &McpLease,
        args: &Map<String, Value>,
        client_ip: &str,
    ) -> Result<Value, String> {
        let st = &self.nodemgt_store;
        match str_arg(args, "action").trim().to_ascii_lowercase().as_str() {
            "list" => {
                let node_uuid = str_arg(args, "node_uuid");
                let node_uuid = node_uuid.trim();
                if !node_uuid.is_empty() {
                    self.mcp_require_node(lease, node_uuid)?;
                }
                let allowed = mcp_authorized_node_set(lease);
                let out: Vec<Outbound> = st
                    .list_outbounds(node_uuid)
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .filter(|r| mcp_node_allowed(lease, allowed.as_ref(), &r.node_uuid))
                    .map(redact_mcp_outbound)
                    .collect();
                Ok(json!({"outbounds": out}))
            }
            "upsert" => {
                let id = str_arg(args, "id");
                let id = id.trim();
                let mut row = if !id.is_empty() {
                    let ex = st.get_outbound(id).map_err(|e| e.to_string())?;
                    self.mcp_require_node(lease, &ex.node_uuid)?;
                    ex
                } else {
                    Outbound::default()
                };
                let nu = str_arg(args, "node_uuid");
                if !nu.trim().is_empty() {
                    self.mcp_require_node(lease, nu.trim())?;
                    row.node_uuid = nu.trim().to_string();
                }
                if row.node_uuid.is_empty() {
                    return Err("node_uuid is required".to_string());
                }
                if let Some(v) = args.get("core").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                    row.core = v.to_string();
                }
                if let Some(v) = args.get("name").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                    row.name = v.to_string();
                }
                if let Some(v) = args.get("protocol").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                    row.protocol = v.to_string();
                }
                if let Some(v) = args.get("settings_json").and_then(Value::as_str) {
                    row.settings_json = v.to_string();
                }
                if let Some(b) = bool_ptr_arg(args, "enabled") {
                    row.enabled = b;
                } else if id.is_empty() {
                    row.enabled = true;
                }
                st.upsert_outbound(&mut row).map_err(|e| e.to_string())?;
                let op_id = self.mcp_push_node_config(&row.node_uuid).unwrap_or_default();
                self.mcp_nodemgt_audit(client_ip, lease, "outbound.upsert", &row.name, &row.node_uuid);
                Ok(json!({"outbound": redact_mcp_outbound(row), "operation_id": op_id}))
            }
            "delete" => {
                let id = str_arg(args, "id");
                let id = id.trim();
                if id.is_empty() {
                    return Err("id is required".to_string());
                }
                let ex = st.get_outbound(id).map_err(|e| e.to_string())?;
                self.mcp_require_node(lease, &ex.node_uuid)?;
                st.delete_outbound(id).map_err(|e| e.to_string())?;
                let op_id = self.mcp_push_node_config(&ex.node_uuid).unwrap_or_default();
                self.mcp_nodemgt_audit(client_ip, lease, "outbound.delete", &ex.name, &ex.node_uuid);
                Ok(json!({"deleted": true, "id": id, "operation_id": op_id}))
            }
            "test" => {
                let id = str_arg(args, "id");
                let id = id.trim();
                if id.is_empty() {
                    return Err("id is required".to_string());
                }
                let out = st.get_outbound(id).map_err(|e| e.to_string())?;
                self.mcp_require_node(lease, &out.node_uuid)?;
                let tag = if !out.name.trim().is_empty() {
                    out.name.trim().to_string()
                } else {
                    out.id.clone()
                };
                if !out.enabled {
                    return Ok(json!({
                        "ok": false,
                        "error": "outbound is disabled",
                        "outbound_id": out.id,
                        "node_uuid": out.node_uuid,
                        "tag": tag,
                    }));
                }
                let res = self
                    .nodemgt_control
                    .probe_outbound(
                        &out.node_uuid,
                        &st.resolve_probe_core(&out),
                        &tag,
                        Duration::from_secs(9),
                    )
                    .await;
                Ok(json!({
                    "ok": res.ok,
                    "latency_ms": res.latency_ms,
                    "status_code": res.status_code,
                    "error": res.error,
                    "outbound_id": out.id,
                    "node_uuid": out.node_uuid,
                    "core": out.core,
                    "tag": tag,
                }))
            }
            _ => Err("action must be list, upsert, delete, or test".to_string()),
        }
    }

    fn mcp_nodemgt_routes(
        &self,
        lease: &McpLease,
        args: &Map<String, Value>,
        client_ip: &str,
    ) -> Result<Value, String> {
        let st = &self.nodemgt_store;
        match str_arg(args, "action").trim().to_ascii_lowercase().as_str() {
            "list" => {
                let node_uuid = str_arg(args, "node_uuid");
                let node_uuid = node_uuid.trim();
                if !node_uuid.is_empty() {
                    self.mcp_require_node(lease, node_uuid)?;
                }
                let allowed = mcp_authorized_node_set(lease);
                let out: Vec<Route> = st
                    .list_routes(node_uuid)
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .filter(|r| mcp_node_allowed(lease, allowed.as_ref(), &r.node_uuid))
                    .collect();
                Ok(json!({"routes": out}))
            }
            "upsert" => {
                let id = str_arg(args, "id");
                let id = id.trim();
                let mut row = if !id.is_empty() {
                    let ex = st.get_route(id).map_err(|e| e.to_string())?;
                    self.mcp_require_node(lease, &ex.node_uuid)?;
                    ex
                } else {
                    Route::default()
                };
                let nu = str_arg(args, "node_uuid");
                if !nu.trim().is_empty() {
                    self.mcp_require_node(lease, nu.trim())?;
                    row.node_uuid = nu.trim().to_string();
                }
                if row.node_uuid.is_empty() {
                    return Err("node_uuid is required".to_string());
                }
                if let Some(v) = args.get("name").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                    row.name = v.to_string();
                }
                if args.contains_key("priority") {
                    row.priority = int64_arg(args, "priority") as i32;
                }
                if let Some(v) = args.get("rule_json").and_then(Value::as_str) {
                    row.rule_json = v.to_string();
                }
                if let Some(b) = bool_ptr_arg(args, "enabled") {
                    row.enabled = b;
                } else if id.is_empty() {
                    row.enabled = true;
                }
                st.upsert_route(&mut row).map_err(|e| e.to_string())?;
                let op_id = self.mcp_push_node_config(&row.node_uuid).unwrap_or_default();
                self.mcp_nodemgt_audit(client_ip, lease, "route.upsert", &row.name, &row.node_uuid);
                Ok(json!({"route": row, "operation_id": op_id}))
            }
            "delete" => {
                let id = str_arg(args, "id");
                let id = id.trim();
                if id.is_empty() {
                    return Err("id is required".to_string());
                }
                let ex = st.get_route(id).map_err(|e| e.to_string())?;
                self.mcp_require_node(lease, &ex.node_uuid)?;
                st.delete_route(id).map_err(|e| e.to_string())?;
                let op_id = self.mcp_push_node_config(&ex.node_uuid).unwrap_or_default();
                self.mcp_nodemgt_audit(client_ip, lease, "route.delete", &ex.name, &ex.node_uuid);
                Ok(json!({"deleted": true, "id": id, "operation_id": op_id}))
            }
            _ => Err("action must be list, upsert, or delete".to_string()),
        }
    }

    async fn mcp_nodemgt_chains(
        &self,
        lease: &McpLease,
        args: &Map<String, Value>,
        client_ip: &str,
    ) -> Result<Value, String> {
        let st = &self.nodemgt_store;
        let allowed = mcp_authorized_node_set(lease);
        match str_arg(args, "action").trim().to_ascii_lowercase().as_str() {
            "list" => {
                let node_uuid = str_arg(args, "node_uuid");
                let node_uuid = node_uuid.trim();
                if !node_uuid.is_empty() {
                    self.mcp_require_node(lease, node_uuid)?;
                }
                let out: Vec<ChainView> = st
                    .list_chain_views(node_uuid)
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .filter(|v| mcp_chain_authorized(lease, allowed.as_ref(), v))
                    .collect();
                Ok(json!({"chains": out}))
            }
            "upsert" => {
                let id = str_arg(args, "id");
                let id = id.trim();
                if !id.is_empty() {
                    let ex = st.get_chain_view(id).map_err(|e| e.to_string())?;
                    if !mcp_chain_authorized(lease, allowed.as_ref(), &ex) {
                        return Err("chain touches unauthorized nodes".to_string());
                    }
                }
                let source_ids = string_slice_arg(args, "source_inbound_ids");
                let landing_ids = string_slice_arg(args, "landing_inbound_ids");
                for in_id in source_ids.iter().chain(landing_ids.iter()) {
                    let ib = st.get_inbound(in_id).map_err(|e| e.to_string())?;
                    self.mcp_require_node(lease, &ib.node_uuid)?;
                }
                let (view, affected_nodes) = st
                    .upsert_chain(ChainUpsert {
                        id: id.to_string(),
                        name: str_arg(args, "name").trim().to_string(),
                        strategy: str_arg(args, "strategy").trim().to_string(),
                        backup_direct: bool_ptr_arg(args, "backup_direct"),
                        fallback_direct: bool_ptr_arg(args, "fallback_direct"),
                        source_inbound_ids: source_ids,
                        landing_inbound_ids: landing_ids,
                        enabled: bool_ptr_arg(args, "enabled"),
                    })
                    .map_err(|e| e.to_string())?;
                for n in &affected_nodes {
                    let _ = self.mcp_push_node_config(n);
                }
                self.mcp_nodemgt_audit(
                    client_ip,
                    lease,
                    "chain.upsert",
                    &view.chain.name,
                    &view.chain.id,
                );
                Ok(json!({"chain": view, "affected_nodes": affected_nodes}))
            }
            "delete" => {
                let id = str_arg(args, "id");
                let id = id.trim();
                if id.is_empty() {
                    return Err("id is required".to_string());
                }
                let ex = st.get_chain_view(id).map_err(|e| e.to_string())?;
                if !mcp_chain_authorized(lease, allowed.as_ref(), &ex) {
                    return Err("chain touches unauthorized nodes".to_string());
                }
                let affected_nodes = st.delete_chain(id).map_err(|e| e.to_string())?;
                for n in &affected_nodes {
                    let _ = self.mcp_push_node_config(n);
                }
                self.mcp_nodemgt_audit(client_ip, lease, "chain.delete", &ex.chain.name, id);
                Ok(json!({"deleted": true, "id": id, "affected_nodes": affected_nodes}))
            }
            "test" => {
                let id = str_arg(args, "id");
                let id = id.trim();
                if id.is_empty() {
                    return Err("id is required".to_string());
                }
                let view = st.get_chain_view(id).map_err(|e| e.to_string())?;
                if !mcp_chain_authorized(lease, allowed.as_ref(), &view) {
                    return Err("chain touches unauthorized nodes".to_string());
                }
                if !view.chain.enabled {
                    return Ok(json!({
                        "ok": false,
                        "error": "chain is disabled",
                        "chain_id": view.chain.id,
                        "results": [],
                    }));
                }
                let mut seen = HashSet::new();
                let mut targets: Vec<(Outbound, String)> = Vec::new();
                for src in &view.sources {
                    if src.outbound_id.trim().is_empty() {
                        continue;
                    }
                    let Ok(root_out) = st.get_outbound(&src.outbound_id) else {
                        continue;
                    };
                    let mut hops = vec![root_out.clone()];
                    let proto = root_out.protocol.trim().to_ascii_lowercase();
                    if proto == "urltest" || proto == "failover" {
                        if let Ok(parsed) = serde_json::from_str::<Value>(&root_out.settings_json) {
                            let mut members = Vec::new();
                            if let Some(arr) = parsed.get("member_ids").and_then(Value::as_array) {
                                for m in arr {
                                    if let Some(mid) = m.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                                        if let Ok(mem) = st.get_outbound(mid) {
                                            members.push(mem);
                                        }
                                    }
                                }
                            }
                            if !members.is_empty() {
                                hops = members;
                            }
                        }
                    }
                    for h in hops {
                        let key = format!("{}::{}", h.node_uuid, h.id);
                        if !seen.insert(key) {
                            continue;
                        }
                        let tag = if !h.name.trim().is_empty() {
                            h.name.trim().to_string()
                        } else {
                            h.id.clone()
                        };
                        targets.push((h, tag));
                    }
                }
                let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_MCP_CHAIN_HOP_PROBES));
                let mut handles = Vec::with_capacity(targets.len());
                for (out, tag) in targets {
                    let sem = Arc::clone(&sem);
                    let ctrl = Arc::clone(&self.nodemgt_control);
                    let store = Arc::clone(&self.nodemgt_store);
                    handles.push(tokio::spawn(async move {
                        let _permit = sem.acquire_owned().await.ok();
                        let res = if !out.enabled {
                            OutboundProbeResult {
                                ok: false,
                                error: "outbound is disabled".to_string(),
                                ..Default::default()
                            }
                        } else {
                            ctrl.probe_outbound(
                                &out.node_uuid,
                                &store.resolve_probe_core(&out),
                                &tag,
                                Duration::from_secs(9),
                            )
                            .await
                        };
                        json!({
                            "node_uuid": out.node_uuid,
                            "outbound_id": out.id,
                            "tag": tag,
                            "ok": res.ok,
                            "latency_ms": res.latency_ms,
                            "status_code": res.status_code,
                            "error": res.error,
                        })
                    }));
                }
                let mut results = Vec::with_capacity(handles.len());
                for h in handles {
                    if let Ok(r) = h.await {
                        results.push(r);
                    }
                }
                let mut passed = 0usize;
                let mut min_latency = 0i64;
                let mut node_any_ok: HashMap<String, bool> = HashMap::new();
                for r in &results {
                    let nu = r.get("node_uuid").and_then(Value::as_str).unwrap_or("");
                    node_any_ok.entry(nu.to_string()).or_insert(false);
                    if r.get("ok").and_then(Value::as_bool).unwrap_or(false) {
                        passed += 1;
                        node_any_ok.insert(nu.to_string(), true);
                        let lat = r.get("latency_ms").and_then(Value::as_i64).unwrap_or(0);
                        if lat > 0 && (min_latency == 0 || lat < min_latency) {
                            min_latency = lat;
                        }
                    }
                }
                let mut overall_ok = !results.is_empty() && passed == results.len();
                let strategy = view.chain.strategy.trim().to_ascii_lowercase();
                if strategy == "failover" || strategy == "urltest" {
                    overall_ok = !node_any_ok.is_empty() && node_any_ok.values().all(|&ok| ok);
                }
                Ok(json!({
                    "ok": overall_ok,
                    "chain_id": view.chain.id,
                    "passed_count": passed,
                    "total_count": results.len(),
                    "min_latency_ms": min_latency,
                    "results": results,
                }))
            }
            _ => Err("action must be list, upsert, delete, or test".to_string()),
        }
    }

    fn mcp_nodemgt_users(
        &self,
        lease: &McpLease,
        args: &Map<String, Value>,
        client_ip: &str,
    ) -> Result<Value, String> {
        mcp_require_all_nodes(lease)?;
        let st = &self.nodemgt_store;
        match str_arg(args, "action").trim().to_ascii_lowercase().as_str() {
            "list" => {
                let rows = st
                    .list_user_views(str_arg(args, "node_uuid").trim())
                    .map_err(|e| e.to_string())?;
                Ok(json!({"users": rows}))
            }
            "upsert" => {
                let id = str_arg(args, "id");
                let id = id.trim();
                let mut row = if !id.is_empty() {
                    st.get_user(id).map_err(|e| e.to_string())?
                } else {
                    NodeUser::default()
                };
                if let Some(v) = args.get("node_uuid").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                    row.node_uuid = v.to_string();
                }
                if let Some(v) = args.get("username").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                    row.username = v.to_string();
                }
                if let Some(v) = args.get("display_name").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                    row.display_name = v.to_string();
                }
                if let Some(v) = args.get("status").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                    row.status = v.to_string();
                } else if id.is_empty() {
                    row.status = USER_ACTIVE.to_string();
                }
                if args.contains_key("quota_bytes") {
                    row.quota_bytes = int64_arg(args, "quota_bytes");
                }
                if args.contains_key("rate_limit_bps") {
                    row.rate_limit_bps = int64_arg(args, "rate_limit_bps");
                }
                if args.contains_key("device_limit") {
                    row.device_limit = int64_arg(args, "device_limit") as i32;
                }
                st.upsert_user(&mut row).map_err(|e| e.to_string())?;
                let mut nodes = st.node_ids_for_user(&row.id).unwrap_or_default();
                if !row.node_uuid.is_empty() {
                    nodes.push(row.node_uuid.clone());
                }
                let mut seen = HashSet::new();
                for n in nodes {
                    let n = n.trim();
                    if !n.is_empty() && seen.insert(n.to_string()) {
                        let _ = self.mcp_push_node_config(n);
                    }
                }
                self.mcp_nodemgt_audit(client_ip, lease, "user.upsert", &row.username, &row.id);
                Ok(json!({"user": row}))
            }
            "delete" => {
                let id = str_arg(args, "id");
                let id = id.trim();
                if id.is_empty() {
                    return Err("id is required".to_string());
                }
                let ex = st.get_user(id).map_err(|e| e.to_string())?;
                let mut nodes = st.node_ids_for_user(id).unwrap_or_default();
                if !ex.node_uuid.is_empty() {
                    nodes.push(ex.node_uuid.clone());
                }
                st.delete_user(id).map_err(|e| e.to_string())?;
                let mut seen = HashSet::new();
                for n in nodes {
                    let n = n.trim();
                    if !n.is_empty() && seen.insert(n.to_string()) {
                        let _ = self.mcp_push_node_config(n);
                    }
                }
                self.mcp_nodemgt_audit(client_ip, lease, "user.delete", &ex.username, id);
                Ok(json!({"deleted": true, "id": id}))
            }
            "set_status" => {
                let id = str_arg(args, "id");
                let id = id.trim();
                let status = str_arg(args, "status");
                let status = status.trim();
                if id.is_empty() || status.is_empty() {
                    return Err("id and status are required".to_string());
                }
                if status == USER_DISABLED {
                    self.nodemgt_ops
                        .disable(&mcp_nodemgt_actor(lease), id, "")
                        .map_err(|e| e.to_string())?;
                } else {
                    st.set_user_status(id, status).map_err(|e| e.to_string())?;
                    for n in st.node_ids_for_user(id).unwrap_or_default() {
                        let _ = self.mcp_push_node_config(&n);
                    }
                }
                let ex = st.get_user(id).map_err(|e| e.to_string())?;
                self.mcp_nodemgt_audit(client_ip, lease, "user.set_status", &ex.username, status);
                Ok(json!({"user": ex}))
            }
            "clear_ips" => {
                let id = str_arg(args, "id");
                let id = id.trim();
                if id.is_empty() {
                    return Err("id is required".to_string());
                }
                let _ = st.get_user(id).map_err(|e| e.to_string())?;
                st.clear_user_ips(id).map_err(|e| e.to_string())?;
                let nodes = st.node_ids_for_user(id).unwrap_or_default();
                if !nodes.is_empty() {
                    let payload = json!({"user_ids": [id]}).to_string();
                    for node_uuid in nodes {
                        let nu = node_uuid.trim();
                        if nu.is_empty() {
                            continue;
                        }
                        let mut cmd = ControlCommand {
                            node_uuid: nu.to_string(),
                            kind: "clearUserIPs".to_string(),
                            payload_json: payload.clone(),
                            status: CMD_PENDING.to_string(),
                            ..Default::default()
                        };
                        if st.enqueue_command(&mut cmd).is_ok() {
                            let _ = self.nodemgt_control.push_pending(nu);
                        }
                    }
                }
                self.mcp_nodemgt_audit(client_ip, lease, "user.clear_ips", id, "");
                Ok(json!({"cleared": true, "id": id}))
            }
            _ => Err("action must be list, upsert, delete, set_status, or clear_ips".to_string()),
        }
    }

    fn mcp_nodemgt_plans(
        &self,
        lease: &McpLease,
        args: &Map<String, Value>,
        client_ip: &str,
    ) -> Result<Value, String> {
        mcp_require_all_nodes(lease)?;
        let st = &self.nodemgt_store;
        match str_arg(args, "action").trim().to_ascii_lowercase().as_str() {
            "list" => {
                let rows = st.list_plans().map_err(|e| e.to_string())?;
                Ok(json!({"plans": rows}))
            }
            "upsert" => {
                let id = str_arg(args, "id");
                let id = id.trim();
                let mut row = if !id.is_empty() {
                    st.get_plan(id).map_err(|e| e.to_string())?
                } else {
                    Plan::default()
                };
                if let Some(v) = args.get("name").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                    row.name = v.to_string();
                }
                if args.contains_key("traffic_bytes") {
                    row.traffic_bytes = int64_arg(args, "traffic_bytes");
                }
                if args.contains_key("duration_days") {
                    row.duration_days = int64_arg(args, "duration_days") as i32;
                }
                if args.contains_key("rate_limit_bps") {
                    row.rate_limit_bps = int64_arg(args, "rate_limit_bps");
                }
                if args.contains_key("device_limit") {
                    row.device_limit = int64_arg(args, "device_limit") as i32;
                }
                st.upsert_plan(&mut row).map_err(|e| e.to_string())?;
                self.mcp_nodemgt_audit(client_ip, lease, "plan.upsert", &row.name, &row.id);
                Ok(json!({"plan": row}))
            }
            "delete" => {
                let id = str_arg(args, "id");
                let id = id.trim();
                if id.is_empty() {
                    return Err("id is required".to_string());
                }
                st.delete_plan(id).map_err(|e| e.to_string())?;
                self.mcp_nodemgt_audit(client_ip, lease, "plan.delete", id, "");
                Ok(json!({"deleted": true, "id": id}))
            }
            _ => Err("action must be list, upsert, or delete".to_string()),
        }
    }

    fn mcp_nodemgt_subscriptions(
        &self,
        lease: &McpLease,
        args: &Map<String, Value>,
        client_ip: &str,
    ) -> Result<Value, String> {
        mcp_require_all_nodes(lease)?;
        let st = &self.nodemgt_store;
        match str_arg(args, "action").trim().to_ascii_lowercase().as_str() {
            "list" => {
                let out: Vec<Subscription> = st
                    .list_subscriptions()
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .map(redact_mcp_subscription)
                    .collect();
                Ok(json!({"subscriptions": out}))
            }
            "upsert" => {
                let id = str_arg(args, "id");
                let id = id.trim();
                let mut row = if !id.is_empty() {
                    st.get_subscription(id).map_err(|e| e.to_string())?
                } else {
                    Subscription::default()
                };
                if let Some(v) = args.get("user_id").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                    row.user_id = v.to_string();
                }
                if let Some(v) = args.get("format").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                    row.format = v.to_string();
                }
                if let Some(b) = bool_ptr_arg(args, "auto_detect") {
                    row.auto_detect = b;
                }
                if let Some(b) = bool_ptr_arg(args, "enabled") {
                    row.enabled = b;
                } else if id.is_empty() {
                    row.enabled = true;
                }
                st.upsert_subscription(&mut row).map_err(|e| e.to_string())?;
                self.mcp_nodemgt_audit(
                    client_ip,
                    lease,
                    "subscription.upsert",
                    &row.user_id,
                    &row.id,
                );
                Ok(json!({"subscription": redact_mcp_subscription(row)}))
            }
            "delete" => {
                let id = str_arg(args, "id");
                let id = id.trim();
                if id.is_empty() {
                    return Err("id is required".to_string());
                }
                st.delete_subscription(id).map_err(|e| e.to_string())?;
                self.mcp_nodemgt_audit(client_ip, lease, "subscription.delete", id, "");
                Ok(json!({"deleted": true, "id": id}))
            }
            _ => Err("action must be list, upsert, or delete".to_string()),
        }
    }

    fn mcp_nodemgt_certs(
        &self,
        lease: &McpLease,
        args: &Map<String, Value>,
        client_ip: &str,
    ) -> Result<Value, String> {
        let st = &self.nodemgt_store;
        match str_arg(args, "action").trim().to_ascii_lowercase().as_str() {
            "list" => {
                let node_uuid = str_arg(args, "node_uuid");
                let node_uuid = node_uuid.trim();
                if !node_uuid.is_empty() {
                    self.mcp_require_node(lease, node_uuid)?;
                }
                let allowed = mcp_authorized_node_set(lease);
                let out: Vec<Certificate> = st
                    .list_certs(node_uuid)
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .filter(|r| mcp_node_allowed(lease, allowed.as_ref(), &r.node_uuid))
                    .map(redact_mcp_cert)
                    .collect();
                Ok(json!({"certs": out}))
            }
            "delete" => {
                let id = str_arg(args, "id");
                let id = id.trim();
                if id.is_empty() {
                    return Err("id is required".to_string());
                }
                let ex = st.get_cert(id).map_err(|e| e.to_string())?;
                self.mcp_require_node(lease, &ex.node_uuid)?;
                st.delete_cert(id).map_err(|e| e.to_string())?;
                self.mcp_nodemgt_audit(client_ip, lease, "cert.delete", &ex.domain, &ex.node_uuid);
                Ok(json!({"deleted": true, "id": id}))
            }
            _ => Err("action must be list or delete".to_string()),
        }
    }

    fn mcp_nodemgt_sync(
        &self,
        lease: &McpLease,
        args: &Map<String, Value>,
        client_ip: &str,
    ) -> Result<Value, String> {
        let raw_action = str_arg(args, "action");
        let action = if raw_action.trim().is_empty() {
            "sync".to_string()
        } else {
            raw_action.trim().to_ascii_lowercase()
        };
        let node_uuid = str_arg(args, "node_uuid");
        let node_uuid = node_uuid.trim();
        if !node_uuid.is_empty() {
            self.mcp_require_node(lease, node_uuid)?;
        }
        let st = &self.nodemgt_store;
        match action.as_str() {
            "sync" => {
                if !node_uuid.is_empty() {
                    let op_id = self.mcp_push_node_config(node_uuid)?;
                    self.mcp_nodemgt_audit(client_ip, lease, "control.sync", node_uuid, &op_id);
                    return Ok(json!({"synced": [node_uuid], "operation_id": op_id}));
                }
                let allowed = mcp_authorized_node_set(lease);
                let inbounds = st.list_inbounds("").map_err(|e| e.to_string())?;
                let mut node_set = HashSet::new();
                for ib in inbounds {
                    if mcp_node_allowed(lease, allowed.as_ref(), &ib.node_uuid) {
                        node_set.insert(ib.node_uuid);
                    }
                }
                let mut synced = Vec::with_capacity(node_set.len());
                for n in node_set {
                    if self.mcp_push_node_config(&n).is_ok() {
                        synced.push(n);
                    }
                }
                self.mcp_nodemgt_audit(client_ip, lease, "control.sync", "authorized", "");
                Ok(json!({"synced": synced}))
            }
            "status" => {
                let allowed = mcp_authorized_node_set(lease);
                let out: Vec<ControlCommand> = st
                    .latest_commands()
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .filter(|cmd| {
                        (node_uuid.is_empty() || cmd.node_uuid == node_uuid)
                            && mcp_node_allowed(lease, allowed.as_ref(), &cmd.node_uuid)
                    })
                    .collect();
                Ok(json!({"delivery": redact_mcp_delivery(&out)}))
            }
            _ => Err("action must be sync or status".to_string()),
        }
    }
}
