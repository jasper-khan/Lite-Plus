use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tokio::sync::Semaphore;

use crate::database::{auditlog, firewall as fwstore};
use crate::nodemgt::cert;
use crate::nodemgt::control::OutboundProbeResult;
use crate::nodemgt::inboundcfg::{self, ProxyAccount};
use crate::nodemgt::models::*;
use crate::nodemgt::ops::{assign_conn, unassign_conn};
use crate::nodemgt::store::chain::{ChainLandingView, ChainUpsert};
use crate::nodemgt::store::route::parse_route_user_ids_value;
use crate::nodemgt::store::{
    ensure_subscription_conn, get_plan_conn, get_user_conn, issue_credential_conn,
    list_assignments_conn, list_inbounds_conn, nodemgt_audit_payload, open_inbound_secrets,
    open_outbound_secrets, replace_grants_conn, replace_user_extra_links_conn,
    save_user_profile_conn, set_user_expiry_and_reset_conn, NodeMgtStore, StoreError,
};
use crate::nodemgt::subhttp::{self, GenerateRequest};
use crate::protocol::v2;
use crate::rpc::{
    ContextMeta, JsonRpcError, JsonRpcRequest, INTERNAL_ERROR, INVALID_PARAMS, PERMISSION_DENIED,
    ROLE_ADMIN,
};
use crate::utils::{log, random, secretcrypt};
use crate::web::firewall::{self, InboundFirewallOp};
use crate::web::jsonrpc::deny_api_key;
use crate::web::rpc_s4::{attach_rotated_grant, require_scheduled_exec_actor};
use crate::web::state::AppState;

const MASKED_SECRET_PLACEHOLDER: &str = "********";
const DEFAULT_REALITY_DEST: &str = "addons.mozilla.org:443";
const NODEMGT_PROBE_RPC_TIMEOUT: Duration = Duration::from_secs(9);
const MAX_CONCURRENT_CHAIN_HOP_PROBES: usize = 8;

pub fn register_s6_methods(state: &Arc<AppState>) {
    let rpc = &state.rpc;

    // Inbounds (4)
    reg(rpc, state, "nodemgt.inbound.list", "List nodemgt inbounds", |st, m, r| {
        Box::pin(async move { handle_inbound_list(&st, &m, &r) })
    });
    reg(rpc, state, "nodemgt.inbound.upsert", "Create or update a nodemgt inbound", |st, m, r| {
        Box::pin(async move { handle_inbound_upsert(&st, &m, &r).await })
    });
    reg(rpc, state, "nodemgt.inbound.reorder", "Reorder nodemgt inbounds for subscription", |st, m, r| {
        Box::pin(async move { handle_inbound_reorder(&st, &m, &r) })
    });
    reg(rpc, state, "nodemgt.inbound.delete", "Delete a nodemgt inbound", |st, m, r| {
        Box::pin(async move { handle_inbound_delete(&st, &m, &r).await })
    });

    // Outbounds (4)
    reg(rpc, state, "nodemgt.outbound.list", "List nodemgt outbounds", |st, m, r| {
        Box::pin(async move { handle_outbound_list(&st, &m, &r) })
    });
    reg(rpc, state, "nodemgt.outbound.upsert", "Create or update a nodemgt outbound", |st, m, r| {
        Box::pin(async move { handle_outbound_upsert(&st, &m, &r) })
    });
    reg(rpc, state, "nodemgt.outbound.delete", "Delete a nodemgt outbound", |st, m, r| {
        Box::pin(async move { handle_outbound_delete(&st, &m, &r) })
    });
    reg(rpc, state, "nodemgt.outbound.test", "Test connectivity of a nodemgt outbound", |st, m, r| {
        Box::pin(async move { handle_outbound_test(&st, &m, &r).await })
    });

    // Routes (3)
    reg(rpc, state, "nodemgt.route.list", "List nodemgt routes", |st, _m, r| {
        Box::pin(async move { handle_route_list(&st, &r) })
    });
    reg(rpc, state, "nodemgt.route.upsert", "Create or update a nodemgt route", |st, m, r| {
        Box::pin(async move { handle_route_upsert(&st, &m, &r) })
    });
    reg(rpc, state, "nodemgt.route.delete", "Delete a nodemgt route", |st, m, r| {
        Box::pin(async move { handle_route_delete(&st, &m, &r) })
    });

    // Chains (4)
    reg(rpc, state, "nodemgt.chain.list", "List nodemgt forward chains", |st, _m, r| {
        Box::pin(async move { handle_chain_list(&st, &r) })
    });
    reg(rpc, state, "nodemgt.chain.upsert", "Create or update a nodemgt forward chain", |st, m, r| {
        Box::pin(async move { handle_chain_upsert(&st, &m, &r) })
    });
    reg(rpc, state, "nodemgt.chain.delete", "Delete a nodemgt forward chain", |st, m, r| {
        Box::pin(async move { handle_chain_delete(&st, &m, &r) })
    });
    reg(rpc, state, "nodemgt.chain.test", "Test connectivity of a nodemgt forward chain", |st, m, r| {
        Box::pin(async move { handle_chain_test(&st, &m, &r).await })
    });

    // Users & Credentials (8)
    reg(rpc, state, "nodemgt.user.list", "List node users", |st, _m, r| {
        Box::pin(async move { handle_user_list(&st, &r) })
    });
    reg(rpc, state, "nodemgt.user.upsert", "Create or update a node user", |st, m, r| {
        Box::pin(async move { handle_user_upsert(&st, &m, &r) })
    });
    reg(rpc, state, "nodemgt.user.delete", "Delete a node user", |st, m, r| {
        Box::pin(async move { handle_user_delete(&st, &m, &r) })
    });
    reg(rpc, state, "nodemgt.user.setStatus", "Enable, disable, or expire a node user", |st, m, r| {
        Box::pin(async move { handle_user_set_status(&st, &m, &r) })
    });
    reg(rpc, state, "nodemgt.user.clearIPs", "Clear recorded client IPs for a node user", |st, m, r| {
        Box::pin(async move { handle_user_clear_ips(&st, &m, &r) })
    });
    reg(rpc, state, "nodemgt.credential.issue", "Issue node-user credentials", |st, m, r| {
        Box::pin(async move { handle_credential_issue(&st, &m, &r) })
    });
    reg(rpc, state, "nodemgt.credential.rotate", "Rotate node-user credentials", |st, m, r| {
        Box::pin(async move { handle_credential_rotate(&st, &m, &r) })
    });
    reg(rpc, state, "nodemgt.credential.revoke", "Revoke node-user credentials", |st, m, r| {
        Box::pin(async move { handle_credential_revoke(&st, &m, &r) })
    });

    // Plans & Assignments (7)
    reg(rpc, state, "nodemgt.plan.list", "List plans", |st, _m, _r| {
        Box::pin(async move { handle_plan_list(&st) })
    });
    reg(rpc, state, "nodemgt.plan.upsert", "Create or update a plan", |st, m, r| {
        Box::pin(async move { handle_plan_upsert(&st, &m, &r) })
    });
    reg(rpc, state, "nodemgt.plan.delete", "Delete a plan", |st, m, r| {
        Box::pin(async move { handle_plan_delete(&st, &m, &r) })
    });
    reg(rpc, state, "nodemgt.assignment.assign", "Assign a plan to a node user", |st, m, r| {
        Box::pin(async move { handle_assign(&st, &m, &r) })
    });
    reg(rpc, state, "nodemgt.assignment.renew", "Renew a node-user assignment", |st, m, r| {
        Box::pin(async move { handle_renew(&st, &m, &r) })
    });
    reg(rpc, state, "nodemgt.assignment.topup", "Add quota to a node user", |st, m, r| {
        Box::pin(async move { handle_topup(&st, &m, &r) })
    });
    reg(rpc, state, "nodemgt.assignment.modify", "Modify quota, rate, devices, or expiry", |st, m, r| {
        Box::pin(async move { handle_modify(&st, &m, &r) })
    });

    // Certs & Root Certs (9)
    reg(rpc, state, "nodemgt.cert.list", "List certificates", |st, m, r| {
        Box::pin(async move { handle_cert_list(&st, &m, &r) })
    });
    reg(rpc, state, "nodemgt.cert.request", "Request a certificate", |st, m, r| {
        Box::pin(async move { handle_cert_request(&st, &m, &r).await })
    });
    reg(rpc, state, "nodemgt.cert.renew", "Renew a certificate", |st, m, r| {
        Box::pin(async move { handle_cert_request(&st, &m, &r).await })
    });
    reg(rpc, state, "nodemgt.cert.delete", "Delete a certificate", |st, m, r| {
        Box::pin(async move { handle_cert_delete(&st, &m, &r) })
    });
    reg(rpc, state, "nodemgt.cert.set_auto_renew", "Set certificate auto-renew", |st, m, r| {
        Box::pin(async move { handle_cert_set_auto_renew(&st, &m, &r) })
    });
    reg(rpc, state, "nodemgt.root_cert.list", "List root certificates", |st, m, _r| {
        Box::pin(async move { handle_root_cert_list(&st, &m) })
    });
    reg(rpc, state, "nodemgt.root_cert.issue", "Issue a root domain certificate", |st, m, r| {
        Box::pin(async move { handle_root_cert_issue(&st, &m, &r).await })
    });
    reg(rpc, state, "nodemgt.root_cert.delete", "Delete a root certificate", |st, m, r| {
        Box::pin(async move { handle_root_cert_delete(&st, &m, &r) })
    });
    reg(rpc, state, "nodemgt.root_cert.set_auto_renew", "Set root certificate auto-renew", |st, m, r| {
        Box::pin(async move { handle_root_cert_set_auto_renew(&st, &m, &r) })
    });

    // Subscriptions (4)
    reg(rpc, state, "nodemgt.subscription.list", "List subscriptions", |st, m, _r| {
        Box::pin(async move { handle_sub_list(&st, &m) })
    });
    reg(rpc, state, "nodemgt.subscription.upsert", "Create or update a subscription", |st, m, r| {
        Box::pin(async move { handle_sub_upsert(&st, &m, &r) })
    });
    reg(rpc, state, "nodemgt.subscription.delete", "Delete a subscription", |st, m, r| {
        Box::pin(async move { handle_sub_delete(&st, &m, &r) })
    });
    reg(rpc, state, "nodemgt.subscription.preview", "Preview a subscription payload", |st, m, r| {
        Box::pin(async move { handle_sub_preview(&st, &m, &r).await })
    });

    // Control, Diag, Settings, Nodes (7)
    reg(rpc, state, "nodemgt.control.sync", "Push pending nodemgt control commands", |st, _m, r| {
        Box::pin(async move { handle_control_sync(&st, &r) })
    });
    reg(rpc, state, "nodemgt.control.status", "Latest nodemgt control delivery per node", |st, _m, r| {
        Box::pin(async move { handle_control_status(&st, &r) })
    });
    reg(rpc, state, "nodemgt.diag.status", "nodemgt diagnostics", |st, _m, r| {
        Box::pin(async move { handle_diag_status(&st, &r) })
    });
    reg(rpc, state, "nodemgt.settings.get", "Get nodemgt certificate issuer settings", |st, m, _r| {
        Box::pin(async move { handle_settings_get(&st, &m) })
    });
    reg(rpc, state, "nodemgt.settings.set", "Save nodemgt certificate issuer settings", |st, m, r| {
        Box::pin(async move { handle_settings_set(&st, &m, &r).await })
    });
    reg(rpc, state, "nodemgt.node.list", "List node dial-stack profiles", |st, _m, _r| {
        Box::pin(async move { handle_node_list(&st) })
    });
    reg(rpc, state, "nodemgt.node.upsert", "Save a node's outbound IP stack", |st, m, r| {
        Box::pin(async move { handle_node_upsert(&st, &m, &r) })
    });

    // Subscription templates (5)
    reg(rpc, state, "nodemgt.template.list", "List subscription templates and client bindings", |st, _m, _r| {
        Box::pin(async move { handle_template_list(&st) })
    });
    reg(rpc, state, "nodemgt.template.upsert", "Create or update a subscription template", |st, m, r| {
        Box::pin(async move { handle_template_upsert(&st, &m, &r).await })
    });
    reg(rpc, state, "nodemgt.template.delete", "Delete an unbound subscription template", |st, m, r| {
        Box::pin(async move { handle_template_delete(&st, &m, &r) })
    });
    reg(rpc, state, "nodemgt.template.bind", "Set or clear a client template binding", |st, m, r| {
        Box::pin(async move { handle_template_bind(&st, &m, &r) })
    });
    reg(rpc, state, "nodemgt.template.preview", "Preview an unsaved template using an authorized user's nodes", |st, _m, r| {
        Box::pin(async move { handle_template_preview(&st, &r).await })
    });
}

fn reg<F>(
    rpc: &crate::rpc::RpcRegistry,
    state: &Arc<AppState>,
    name: &str,
    summary: &str,
    f: F,
) where
    F: Fn(
            Arc<AppState>,
            ContextMeta,
            JsonRpcRequest,
        ) -> Pin<Box<dyn Future<Output = Result<Value, JsonRpcError>> + Send>>
        + Send
        + Sync
        + 'static,
{
    let st = Arc::clone(state);
    let f = Arc::new(f);
    let _ = rpc.register_group(
        ROLE_ADMIN,
        name,
        Arc::new(move |meta, req| f(Arc::clone(&st), meta, req)),
        summary,
    );
}

fn bind_params<T: serde::de::DeserializeOwned + Default>(
    req: &JsonRpcRequest,
) -> Result<T, JsonRpcError> {
    match &req.params {
        None | Some(Value::Null) => Ok(T::default()),
        Some(v) => serde_json::from_value(v.clone())
            .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e.to_string(), None)),
    }
}

fn nodemgt_err(err: StoreError) -> JsonRpcError {
    let code = if err.is_invalid_param() {
        INVALID_PARAMS
    } else {
        INTERNAL_ERROR
    };
    JsonRpcError::new(code, err.to_string(), None)
}

fn nodemgt_actor(meta: &ContextMeta) -> String {
    let u = meta.principal.user_uuid.trim();
    if u.is_empty() {
        "admin".to_string()
    } else {
        u.to_string()
    }
}

fn nodemgt_audit(
    state: &AppState,
    meta: &ContextMeta,
    action: &str,
    target: &str,
    detail: &str,
    extra: &[(&str, &str)],
) {
    let (key, mut params) = nodemgt_audit_payload(action, target, detail);
    for (k, v) in extra {
        if !v.trim().is_empty() {
            params.insert((*k).to_string(), (*v).to_string());
        }
    }
    let actor = meta.principal.user_uuid.as_str();
    auditlog::event(
        &state.db,
        &meta.remote_ip,
        actor,
        "nodemgt",
        key,
        Some(&params),
    );
}

fn nodemgt_user_label(st: &NodeMgtStore, user_id: &str) -> String {
    let uid = user_id.trim();
    if uid.is_empty() {
        return String::new();
    }
    if let Ok(user) = st.get_user(uid) {
        if !user.username.trim().is_empty() {
            return user.username.trim().to_string();
        }
    }
    uid.to_string()
}

fn nodemgt_node_label(state: &AppState, uuid: &str) -> String {
    let u = uuid.trim();
    if u.is_empty() {
        return String::new();
    }
    let name = state.clients.display_name(u);
    if !name.trim().is_empty() {
        name.trim().to_string()
    } else {
        u.to_string()
    }
}

fn nodemgt_push(state: &Arc<AppState>, node_uuid: &str) {
    nodemgt_push_nodes(state, &[node_uuid.to_string()]);
}

fn nodemgt_push_nodes(state: &Arc<AppState>, node_uuids: &[String]) {
    let mut seen = HashSet::new();
    let mut ids = Vec::new();
    for id in node_uuids {
        let id = id.trim();
        if id.is_empty() || !seen.insert(id.to_string()) {
            continue;
        }
        if !matches!(state.clients.get_client_by_uuid(id), Ok(Some(_))) {
            continue;
        }
        ids.push(id.to_string());
    }
    if ids.is_empty() {
        return;
    }
    let ctrl = Arc::clone(&state.nodemgt_control);
    tokio::spawn(async move {
        for id in ids {
            if let Err(err) = ctrl.enqueue_apply_config(&id) {
                log::warn("nodemgt", &format!("enqueue apply {id}: {err}"));
                continue;
            }
            let _ = ctrl.push_pending(&id);
        }
    });
}

fn nodemgt_push_user(state: &Arc<AppState>, user_id: &str) {
    if let Ok(ids) = state.nodemgt_store.node_ids_for_user(user_id) {
        nodemgt_push_nodes(state, &ids);
    }
}

fn nodemgt_enqueue_apply(state: &Arc<AppState>, node_uuid: &str) -> Result<String, StoreError> {
    let node_uuid = node_uuid.trim();
    if node_uuid.is_empty() {
        return Ok(String::new());
    }
    if !matches!(state.clients.get_client_by_uuid(node_uuid), Ok(Some(_))) {
        return Ok(String::new());
    }
    let op_id = state.nodemgt_control.enqueue_apply_config_op(node_uuid)?;
    let ctrl = Arc::clone(&state.nodemgt_control);
    let uuid = node_uuid.to_string();
    tokio::spawn(async move {
        if let Err(err) = ctrl.push_pending(&uuid) {
            log::warn("nodemgt", &format!("push pending {uuid}: {err}"));
        }
    });
    Ok(op_id)
}

fn delivery_status(status: &str) -> &str {
    match status.trim().to_ascii_lowercase().as_str() {
        CMD_SENT => "sent",
        CMD_APPLIED => "applied",
        CMD_FAILED => "failed",
        CMD_SUPERSEDED => "superseded",
        CMD_PENDING | "" => "saved",
        _ => status,
    }
}

fn command_view(cmd: &ControlCommand) -> Value {
    json!({
        "node_uuid": cmd.node_uuid,
        "operation_id": cmd.operation_id,
        "kind": cmd.kind,
        "status": delivery_status(&cmd.status),
        "last_error": cmd.last_error,
        "updated_at": cmd.updated_at,
        "created_at": cmd.created_at,
    })
}

fn preload_firewall_linked_map(state: &AppState, rows: &[Inbound]) -> HashSet<String> {
    let mut linked = HashSet::new();
    let mut seen_nodes = HashSet::new();
    for r in rows {
        let node_uuid = r.node_uuid.trim();
        if node_uuid.is_empty() || !seen_nodes.insert(node_uuid.to_string()) {
            continue;
        }
        let Ok(Some(fw_row)) = fwstore::get(&state.db, node_uuid) else {
            continue;
        };
        for rule in fwstore::intent_from_row(Some(&fw_row)).rules {
            if rule.origin == v2::FIREWALL_ORIGIN_INBOUND && !rule.inbound_id.is_empty() {
                linked.insert(format!("{node_uuid}\0{}", rule.inbound_id));
            }
        }
    }
    linked
}

fn inbound_view(state: &AppState, row: &Inbound) -> Value {
    let fw_linked = state.firewall.inbound_linked(&row.node_uuid, &row.id);
    inbound_view_with_linked(row, fw_linked)
}

fn inbound_view_with_linked(row: &Inbound, fw_linked: bool) -> Value {
    let opened = open_inbound_secrets(row.clone());
    let s = inboundcfg::parse(&opened.settings_json);
    let transport = if row.protocol.eq_ignore_ascii_case("shadowsocks") {
        inboundcfg::effective_ss_network(&s).to_string()
    } else {
        s.transport.clone()
    };
    let mut view = Map::new();
    view.insert("id".to_string(), json!(row.id));
    view.insert("node_uuid".to_string(), json!(row.node_uuid));
    view.insert("core".to_string(), json!(row.core));
    view.insert("name".to_string(), json!(row.name));
    view.insert("protocol".to_string(), json!(row.protocol));
    view.insert("listen".to_string(), json!(row.listen));
    view.insert("port".to_string(), json!(row.port));
    view.insert("sort_index".to_string(), json!(row.sort_index));
    view.insert("enabled".to_string(), json!(row.enabled));
    view.insert("revision".to_string(), json!(row.revision));
    view.insert("created_at".to_string(), json!(row.created_at));
    view.insert("updated_at".to_string(), json!(row.updated_at));
    view.insert("stack".to_string(), json!(s.stack));
    view.insert("public_host".to_string(), json!(s.public_host));
    view.insert("public_port".to_string(), json!(s.public_port));
    view.insert("flow".to_string(), json!(s.flow));
    view.insert("transport".to_string(), json!(transport));
    view.insert("security".to_string(), json!(s.security));
    view.insert("sni".to_string(), json!(s.sni));
    view.insert("tls_domain".to_string(), json!(s.tls_domain));
    view.insert("alpn".to_string(), json!(s.alpn));
    view.insert("cert_id".to_string(), json!(s.cert_id));
    view.insert("reality_dest".to_string(), json!(s.reality_dest));
    view.insert("reality_server_names".to_string(), json!(s.reality_server_names));
    view.insert("reality_short_id".to_string(), json!(s.reality_short_id));
    view.insert("reality_public_key".to_string(), json!(s.reality_public_key));
    view.insert("ws_path".to_string(), json!(s.ws_path));
    view.insert("ws_host".to_string(), json!(s.ws_host));
    view.insert("grpc_service".to_string(), json!(s.grpc_service));
    view.insert("grpc_multi".to_string(), json!(s.grpc_multi));
    view.insert("http_path".to_string(), json!(s.http_path));
    view.insert("http_host".to_string(), json!(s.http_host));
    view.insert("http_mode".to_string(), json!(s.http_mode));
    view.insert("tcp_header".to_string(), json!(s.tcp_header));
    view.insert("tcp_host".to_string(), json!(s.tcp_host));
    view.insert("ss_method".to_string(), json!(s.ss_method));
    view.insert("ss_password".to_string(), json!(s.ss_password));
    view.insert("accounts".to_string(), json!(s.accounts));
    view.insert("allow_transparent".to_string(), json!(s.allow_transparent));
    view.insert("fingerprint".to_string(), json!(s.fingerprint));
    view.insert("spider_x".to_string(), json!(s.spider_x));
    view.insert("sniffing".to_string(), json!(s.sniffing));
    view.insert("dest_override".to_string(), json!(s.dest_override));
    view.insert("route_only".to_string(), json!(inboundcfg::effective_route_only(&s)));
    view.insert("exclude_from_sub".to_string(), json!(s.exclude_from_sub));
    view.insert("share_strategy".to_string(), json!(s.share_strategy));
    view.insert("firewall_linked".to_string(), json!(fw_linked));
    if row.protocol.eq_ignore_ascii_case("shadowsocks") {
        view.insert(
            "ss_network".to_string(),
            json!(inboundcfg::effective_ss_network(&s)),
        );
    }
    if row.core.eq_ignore_ascii_case(CORE_SING_BOX)
        && inboundcfg::inbound_listens_udp(&row.protocol, &s)
    {
        view.insert(
            "udp_fragment".to_string(),
            json!(inboundcfg::effective_udp_fragment(&row.protocol, &s)),
        );
    }
    Value::Object(view)
}

// ============================================================================
// Inbounds (4)
// ============================================================================

#[derive(Deserialize, Default)]
#[serde(default)]
struct NodeFilterParam {
    node_uuid: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct IdParam {
    id: String,
}

fn handle_inbound_list(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let p: NodeFilterParam = bind_params(req).unwrap_or_default();
    let rows = state
        .nodemgt_store
        .list_inbounds(&p.node_uuid)
        .map_err(nodemgt_err)?;
    let linked = preload_firewall_linked_map(state, &rows);
    let out: Vec<Value> = rows
        .iter()
        .map(|row| {
            let key = format!("{}\0{}", row.node_uuid.trim(), row.id);
            inbound_view_with_linked(row, linked.contains(&key))
        })
        .collect();
    Ok(Value::Array(out))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct InboundUpsertParams {
    id: String,
    node_uuid: String,
    core: String,
    name: String,
    protocol: String,
    listen: String,
    port: i32,
    enabled: Option<bool>,
    stack: String,
    public_host: String,
    public_port: Option<i32>,
    flow: String,
    transport: String,
    security: String,
    sni: String,
    tls_domain: String,
    alpn: String,
    cert_id: String,
    reality_dest: String,
    reality_server_names: String,
    reality_private_key: String,
    reality_short_id: String,
    reality_public_key: String,
    ws_path: String,
    ws_host: String,
    grpc_service: String,
    grpc_multi: Option<bool>,
    http_path: String,
    http_host: String,
    http_mode: String,
    tcp_header: String,
    tcp_host: String,
    ss_method: String,
    udp_fragment: Option<bool>,
    accounts: Vec<ProxyAccount>,
    allow_transparent: Option<bool>,
    fingerprint: String,
    spider_x: String,
    sniffing: Option<bool>,
    dest_override: String,
    route_only: Option<bool>,
    sort_index: Option<i32>,
    exclude_from_sub: Option<bool>,
    share_strategy: String,
    firewall_allow: Option<bool>,
    grant: String,
    page_id: String,
}

async fn handle_inbound_upsert(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let mut p: InboundUpsertParams = bind_params(req)?;
    if p.name.trim().is_empty() || p.node_uuid.trim().is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "name and node required",
            None,
        ));
    }
    if p.protocol.is_empty() {
        p.protocol = "vless".to_string();
    }
    if p.core.is_empty() {
        p.core = inboundcfg::default_core(&p.protocol).to_string();
    }
    if p.protocol.eq_ignore_ascii_case("anytls") {
        p.core = CORE_SING_BOX.to_string();
        p.transport = inboundcfg::default_transport(&p.protocol).to_string();
        if p.security.trim().is_empty() || p.security.eq_ignore_ascii_case("none") {
            p.security = inboundcfg::default_security(&p.protocol).to_string();
        }
    }
    if p.protocol.eq_ignore_ascii_case("http") {
        p.transport = inboundcfg::default_transport(&p.protocol).to_string();
        if p.security.eq_ignore_ascii_case("reality") || p.security.trim().is_empty() {
            p.security = "none".to_string();
        }
        p.tcp_header.clear();
    }
    if p.protocol.eq_ignore_ascii_case("shadowsocks") {
        p.transport = inboundcfg::normalize_ss_network(&p.transport).to_string();
        if p.security.eq_ignore_ascii_case("reality") || p.security.trim().is_empty() {
            p.security = "none".to_string();
        }
        p.tcp_header.clear();
        if p.ss_method.trim().is_empty() {
            p.ss_method = inboundcfg::default_ss_method().to_string();
        }
    }
    if p.port <= 0 {
        p.port = 443;
    }
    if p.port > 65535 {
        return Err(JsonRpcError::new(INVALID_PARAMS, "invalid inbound port", None));
    }
    if p.stack.is_empty() {
        p.stack = "ipv4".to_string();
    }
    if p.transport.is_empty() {
        p.transport = inboundcfg::default_transport(&p.protocol).to_string();
    }
    if p.security == "tls" && p.cert_id.trim().is_empty() {
        return Err(JsonRpcError::new(INVALID_PARAMS, "certificate required", None));
    }

    let st = &state.nodemgt_store;
    let mut existing: Option<Inbound> = None;
    let mut old_cfg = inboundcfg::Settings::default();
    let mut ss_password = String::new();
    if !p.id.trim().is_empty() {
        if let Ok(ex) = st.get_inbound(&p.id) {
            old_cfg = inboundcfg::parse(&ex.settings_json);
            ss_password = old_cfg.ss_password.clone();
            if p.reality_private_key.trim().is_empty()
                || p.reality_private_key.trim() == MASKED_SECRET_PLACEHOLDER
            {
                p.reality_private_key = old_cfg.reality_private_key.clone();
            }
            if p.reality_public_key.trim().is_empty() {
                p.reality_public_key = old_cfg.reality_public_key.clone();
            }
            if p.reality_short_id.trim().is_empty() {
                p.reality_short_id = old_cfg.reality_short_id.clone();
            }
            existing = Some(ex);
        }
    }

    if p.security == "reality" {
        p.transport = "tcp".to_string();
        if p.reality_dest.trim().is_empty() {
            p.reality_dest = DEFAULT_REALITY_DEST.to_string();
        }
        if p.fingerprint.trim().is_empty() {
            p.fingerprint = "chrome".to_string();
        }
        if p.reality_server_names.trim().is_empty() {
            p.reality_server_names = inboundcfg::dest_host(&p.reality_dest);
        }
        if p.reality_private_key.trim().is_empty() || p.reality_public_key.trim().is_empty() {
            let (priv_k, pub_k) = inboundcfg::generate_reality_keys();
            p.reality_private_key = priv_k;
            p.reality_public_key = pub_k;
        }
        if p.reality_short_id.trim().is_empty() {
            p.reality_short_id = hex::encode(random::random_bytes(4));
        }
    }

    if !p.cert_id.trim().is_empty() && p.security == "tls" {
        if let Ok(issued) = st.get_cert(&p.cert_id) {
            if p.tls_domain.trim().is_empty() {
                p.tls_domain = issued.share_domain.trim().to_string();
            }
            if p.sni.trim().is_empty() {
                let sd = if !p.tls_domain.trim().is_empty() {
                    p.tls_domain.as_str()
                } else {
                    issued.share_domain.as_str()
                };
                p.sni = cert::usable_share_host(&issued.domain, sd);
            }
        }
    }

    let sniffing = p.sniffing.unwrap_or(false);
    let mut dest_override = p.dest_override.trim().to_string();
    if sniffing && dest_override.is_empty() {
        dest_override = inboundcfg::default_dest_override().to_string();
    }
    let route_only = p.route_only.unwrap_or(sniffing);
    let grpc_multi = p.grpc_multi.unwrap_or(false);
    let mut share_strategy = inboundcfg::normalize_share_strategy(&p.share_strategy);
    if p.exclude_from_sub == Some(true) {
        share_strategy = "none";
    }
    let exclude_from_sub = share_strategy == "none";
    if share_strategy == "other" && p.public_host.trim().is_empty() {
        return Err(JsonRpcError::new(INVALID_PARAMS, "address required", None));
    }
    let public_host = if share_strategy == "other" {
        p.public_host.trim().to_string()
    } else {
        String::new()
    };
    let sort_index = match p.sort_index {
        Some(idx) => idx,
        None => match existing {
            Some(ref ex) => ex.sort_index,
            None if p.id.trim().is_empty() => st.next_inbound_sort_index(""),
            None => 0,
        },
    };
    let public_port = match p.public_port {
        Some(pp) => pp,
        None => existing
            .as_ref()
            .map(|ex| inboundcfg::parse(&ex.settings_json).public_port)
            .unwrap_or(0),
    };

    let mut cfg = inboundcfg::Settings {
        stack: p.stack.clone(),
        public_host,
        public_port,
        flow: p.flow,
        transport: p.transport.clone(),
        security: p.security.clone(),
        sni: p.sni,
        tls_domain: p.tls_domain.trim().to_string(),
        alpn: p.alpn,
        cert_id: p.cert_id,
        reality_dest: p.reality_dest,
        reality_server_names: p.reality_server_names,
        reality_private_key: p.reality_private_key,
        reality_short_id: p.reality_short_id,
        reality_public_key: p.reality_public_key,
        ws_path: p.ws_path,
        ws_host: p.ws_host,
        grpc_service: p.grpc_service,
        grpc_multi,
        http_path: p.http_path,
        http_host: p.http_host,
        http_mode: p.http_mode,
        tcp_header: p.tcp_header,
        tcp_host: p.tcp_host,
        ss_method: p.ss_method,
        ss_password,
        ss_network: String::new(),
        udp_fragment: p.udp_fragment,
        accounts: Vec::new(),
        allow_transparent: false,
        fingerprint: p.fingerprint,
        spider_x: p.spider_x,
        sniffing,
        dest_override,
        route_only,
        exclude_from_sub,
        share_strategy: share_strategy.to_string(),
    };
    if p.protocol.eq_ignore_ascii_case("shadowsocks") {
        cfg.ss_network = p.transport;
        cfg.transport = "tcp".to_string();
    }
    if !p.core.eq_ignore_ascii_case(CORE_SING_BOX)
        || !inboundcfg::inbound_listens_udp(&p.protocol, &cfg)
    {
        cfg.udp_fragment = None;
    }
    if p.protocol.eq_ignore_ascii_case("http") {
        let mut old_pass_by_user = HashMap::new();
        for oa in &old_cfg.accounts {
            old_pass_by_user.insert(oa.user.trim().to_string(), oa.pass.clone());
        }
        let mut accounts_input = Vec::with_capacity(p.accounts.len());
        for mut acc in p.accounts {
            if acc.pass.trim() == MASKED_SECRET_PLACEHOLDER {
                if let Some(prev) = old_pass_by_user.get(acc.user.trim()) {
                    if !prev.is_empty() {
                        acc.pass = prev.clone();
                    }
                }
            }
            accounts_input.push(acc);
        }
        cfg.accounts = inboundcfg::normalize_accounts(&accounts_input);
        if cfg.accounts.is_empty() {
            cfg.accounts = vec![inboundcfg::random_proxy_account()];
        }
        if let Some(at) = p.allow_transparent {
            cfg.allow_transparent = at;
        }
    }
    if inboundcfg::effective_route_only(&cfg) {
        cfg.route_only = true;
    }
    if p.security.eq_ignore_ascii_case("reality") {
        cfg.sni = inboundcfg::share_sni(&cfg);
    }
    if p.protocol.eq_ignore_ascii_case("shadowsocks")
        && inboundcfg::is_ss2022(&cfg.ss_method)
        && cfg.ss_password.trim().is_empty()
    {
        cfg.ss_password = inboundcfg::generate_ss2022_key(&cfg.ss_method);
    }

    let enabled = p.enabled.unwrap_or(true);
    let mut row = Inbound {
        id: p.id,
        node_uuid: p.node_uuid,
        core: p.core,
        name: p.name,
        protocol: p.protocol.clone(),
        listen: inboundcfg::listen_for_stack(&p.stack, &p.listen),
        port: p.port,
        sort_index,
        settings_json: cfg.marshal(),
        stream_json: inboundcfg::stream_json(&cfg, &p.protocol),
        enabled,
        ..Default::default()
    };

    let was_linked = existing
        .as_ref()
        .map(|ex| state.firewall.inbound_linked(&ex.node_uuid, &ex.id))
        .unwrap_or(false);
    let op = firewall::planned_inbound_firewall_op(
        was_linked,
        p.firewall_allow,
        existing.as_ref(),
        &row,
        &cfg,
    );
    if !row.node_uuid.trim().is_empty() {
        if let Ok(Some(host)) = state.clients.get_client_by_uuid(&row.node_uuid) {
            if let Err(err) = firewall::check_inbound_host_stack(&p.stack, &host.ipv4, &host.ipv6) {
                return Err(JsonRpcError::new(INVALID_PARAMS, err, None));
            }
        }
    }

    let mut grant_info: Option<(String, DateTime<Utc>, u64)> = None;
    if op != InboundFirewallOp::None {
        let node_present = matches!(state.clients.get_client_by_uuid(&row.node_uuid), Ok(Some(_)));
        if op == InboundFirewallOp::Link && enabled && node_present {
            state
                .firewall
                .ensure_apply_allowed(&row.node_uuid)
                .map_err(|e| JsonRpcError::new(PERMISSION_DENIED, e, None))?;
        }
        if node_present {
            let user_uuid = require_scheduled_exec_actor(state, meta)?;
            let (exp, epoch) = state
                .remotectl
                .take_exec_grant(&p.grant, &user_uuid, &meta.session_token, &p.page_id)
                .map_err(|e| JsonRpcError::new(PERMISSION_DENIED, e.to_string(), None))?;
            grant_info = Some((user_uuid, exp, epoch));
        }
    }

    st.upsert_inbound(&mut row).map_err(nodemgt_err)?;
    nodemgt_audit(state, meta, "nodemgt.inbound.upsert", &row.id, &row.name, &[]);

    match op {
        InboundFirewallOp::Link => {
            state
                .firewall
                .link_inbound(&row.node_uuid, &row)
                .await
                .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
        }
        InboundFirewallOp::Unlink => {
            state
                .firewall
                .unlink_inbound(&row.node_uuid, &row.id)
                .await
                .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
        }
        InboundFirewallOp::None => {}
    }

    let chain_nodes = st.sync_chains_for_landing(&row.id).map_err(nodemgt_err)?;
    let mut push_list = vec![row.node_uuid.clone()];
    push_list.extend(chain_nodes);
    nodemgt_push_nodes(state, &push_list);

    let view = inbound_view(state, &row);
    if let Some((user_uuid, exp, epoch)) = grant_info {
        let payload = match view {
            Value::Object(map) => map,
            other => {
                let mut map = Map::new();
                map.insert("data".to_string(), other);
                map
            }
        };
        return Ok(attach_rotated_grant(
            state,
            &user_uuid,
            &meta.session_token,
            &p.page_id,
            exp,
            epoch,
            payload,
        ));
    }
    Ok(view)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct InboundDeleteParams {
    id: String,
    grant: String,
    page_id: String,
}

async fn handle_inbound_delete(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let p: InboundDeleteParams = bind_params(req).unwrap_or_default();
    let st = &state.nodemgt_store;
    let row = st.get_inbound(&p.id).map_err(nodemgt_err)?;
    let mut grant_info: Option<(String, DateTime<Utc>, u64)> = None;
    if state.firewall.inbound_linked(&row.node_uuid, &row.id) {
        if !matches!(state.clients.get_client_by_uuid(&row.node_uuid), Ok(Some(_))) {
            state
                .firewall
                .unlink_inbound(&row.node_uuid, &row.id)
                .await
                .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
        } else {
            let user_uuid = require_scheduled_exec_actor(state, meta)?;
            let (exp, epoch) = state
                .remotectl
                .take_exec_grant(&p.grant, &user_uuid, &meta.session_token, &p.page_id)
                .map_err(|e| JsonRpcError::new(PERMISSION_DENIED, e.to_string(), None))?;
            grant_info = Some((user_uuid, exp, epoch));
            state
                .firewall
                .unlink_inbound(&row.node_uuid, &row.id)
                .await
                .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
        }
    }
    let chain_nodes = st.detach_inbound_chains(&p.id).map_err(nodemgt_err)?;
    st.delete_inbound(&p.id).map_err(nodemgt_err)?;
    nodemgt_audit(state, meta, "nodemgt.inbound.delete", &p.id, &row.name, &[]);
    let mut push_list = vec![row.node_uuid.clone()];
    push_list.extend(chain_nodes);
    nodemgt_push_nodes(state, &push_list);
    let mut out = Map::new();
    out.insert("ok".to_string(), json!(true));
    if let Some((user_uuid, exp, epoch)) = grant_info {
        return Ok(attach_rotated_grant(
            state,
            &user_uuid,
            &meta.session_token,
            &p.page_id,
            exp,
            epoch,
            out,
        ));
    }
    Ok(Value::Object(out))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct InboundReorderParams {
    node_uuid: String,
    ids: Vec<String>,
}

fn handle_inbound_reorder(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let p: InboundReorderParams = bind_params(req)?;
    if p.ids.is_empty() {
        return Err(JsonRpcError::new(INVALID_PARAMS, "ids required", None));
    }
    let st = &state.nodemgt_store;
    st.reorder_inbounds(&p.node_uuid, &p.ids)
        .map_err(nodemgt_err)?;
    let label = nodemgt_node_label(state, &p.node_uuid);
    nodemgt_audit(state, meta, "nodemgt.inbound.reorder", &p.node_uuid, &label, &[]);
    if !p.node_uuid.is_empty() {
        nodemgt_push(state, &p.node_uuid);
    }
    let rows = st.list_inbounds(&p.node_uuid).map_err(nodemgt_err)?;
    let linked = preload_firewall_linked_map(state, &rows);
    let out: Vec<Value> = rows
        .iter()
        .map(|row| {
            let key = format!("{}\0{}", row.node_uuid.trim(), row.id);
            inbound_view_with_linked(row, linked.contains(&key))
        })
        .collect();
    Ok(Value::Array(out))
}

// ============================================================================
// Outbounds (4)
// ============================================================================

fn bool_from_json_val(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s.eq_ignore_ascii_case("true") || s == "1",
        _ => false,
    }
}

fn outbound_view(row: &Outbound) -> Value {
    let opened = open_outbound_secrets(row.clone());
    let parsed: Value = serde_json::from_str(&opened.settings_json).unwrap_or(Value::Null);
    let get_str = |k: &str| -> String {
        parsed
            .get(k)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let dest_port = parsed.get("port").and_then(Value::as_i64).unwrap_or(0);
    let raw_transport = get_str("transport");
    let raw_ss_network = get_str("ss_network");
    let transport = if row.protocol.eq_ignore_ascii_case("shadowsocks") {
        inboundcfg::effective_ss_network(&inboundcfg::Settings {
            transport: raw_transport,
            ss_network: raw_ss_network,
            ..Default::default()
        })
        .to_string()
    } else {
        raw_transport
    };
    json!({
        "id": row.id,
        "node_uuid": row.node_uuid,
        "core": row.core,
        "name": row.name,
        "protocol": row.protocol,
        "enabled": row.enabled,
        "revision": row.revision,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
        "address": get_str("address"),
        "dest_port": dest_port,
        "username": get_str("username"),
        "password": get_str("password"),
        "uuid": get_str("uuid"),
        "flow": get_str("flow"),
        "domain_strategy": get_str("domain_strategy"),
        "transport": transport,
        "security": get_str("security"),
        "sni": get_str("sni"),
        "alpn": get_str("alpn"),
        "fingerprint": get_str("fingerprint"),
        "ws_path": get_str("ws_path"),
        "ws_host": get_str("ws_host"),
        "grpc_service": get_str("grpc_service"),
        "ss_method": get_str("ss_method"),
        "via_outbound": get_str("via_outbound"),
        "reality_public_key": get_str("reality_public_key"),
        "reality_short_id": get_str("reality_short_id"),
        "spider_x": get_str("spider_x"),
        "source_inbound_id": get_str("source_inbound_id"),
        "chain_managed": bool_from_json_val(parsed.get("chain_managed")),
        "route_managed": bool_from_json_val(parsed.get("route_managed")),
        "settings_json": opened.settings_json,
    })
}

fn handle_outbound_list(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let p: NodeFilterParam = bind_params(req).unwrap_or_default();
    let rows = state
        .nodemgt_store
        .list_outbounds(&p.node_uuid)
        .map_err(nodemgt_err)?;
    Ok(Value::Array(rows.iter().map(outbound_view).collect()))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct OutboundUpsertParams {
    id: String,
    node_uuid: String,
    core: String,
    name: String,
    protocol: String,
    enabled: Option<bool>,
    address: String,
    dest_port: i32,
    username: String,
    password: String,
    uuid: String,
    flow: String,
    domain_strategy: String,
    transport: String,
    security: String,
    sni: String,
    alpn: String,
    fingerprint: String,
    ws_path: String,
    ws_host: String,
    grpc_service: String,
    ss_method: String,
    via_outbound: String,
    reality_public_key: String,
    reality_short_id: String,
    spider_x: String,
    source_inbound_id: String,
}

fn handle_outbound_upsert(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let mut p: OutboundUpsertParams = bind_params(req)?;
    if p.name.trim().is_empty() || p.node_uuid.trim().is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "name and node required",
            None,
        ));
    }
    if p.protocol.is_empty() {
        p.protocol = "freedom".to_string();
    }
    if p.protocol.eq_ignore_ascii_case("anytls")
        || p.protocol.eq_ignore_ascii_case("hysteria2")
        || p.protocol.eq_ignore_ascii_case("tuic")
    {
        p.core = CORE_SING_BOX.to_string();
        if p.protocol.eq_ignore_ascii_case("hysteria2") || p.protocol.eq_ignore_ascii_case("tuic") {
            p.transport = "quic".to_string();
            p.fingerprint.clear();
        } else {
            p.transport = "tcp".to_string();
        }
        if p.security.trim().is_empty() || p.security.eq_ignore_ascii_case("none") {
            p.security = "tls".to_string();
        }
    }
    let st = &state.nodemgt_store;
    if p.password.trim() == MASKED_SECRET_PLACEHOLDER {
        if !p.id.trim().is_empty() {
            if let Ok(existing) = st.get_outbound(&p.id) {
                let parsed: Value =
                    serde_json::from_str(&existing.settings_json).unwrap_or(Value::Null);
                p.password = parsed
                    .get("password")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
            } else {
                p.password.clear();
            }
        } else {
            p.password.clear();
        }
    }
    let mut cfg_map = Map::new();
    cfg_map.insert("address".to_string(), json!(p.address));
    cfg_map.insert("port".to_string(), json!(p.dest_port));
    cfg_map.insert("username".to_string(), json!(p.username));
    cfg_map.insert("password".to_string(), json!(p.password));
    cfg_map.insert("uuid".to_string(), json!(p.uuid));
    cfg_map.insert("flow".to_string(), json!(p.flow));
    cfg_map.insert("domain_strategy".to_string(), json!(p.domain_strategy));
    cfg_map.insert("transport".to_string(), json!(p.transport));
    cfg_map.insert("security".to_string(), json!(p.security));
    cfg_map.insert("sni".to_string(), json!(p.sni));
    cfg_map.insert("alpn".to_string(), json!(p.alpn));
    cfg_map.insert("fingerprint".to_string(), json!(p.fingerprint));
    cfg_map.insert("ws_path".to_string(), json!(p.ws_path));
    cfg_map.insert("ws_host".to_string(), json!(p.ws_host));
    cfg_map.insert("grpc_service".to_string(), json!(p.grpc_service));
    cfg_map.insert("via_outbound".to_string(), json!(p.via_outbound));
    cfg_map.insert("reality_public_key".to_string(), json!(p.reality_public_key));
    cfg_map.insert("reality_short_id".to_string(), json!(p.reality_short_id));
    cfg_map.insert("spider_x".to_string(), json!(p.spider_x));
    cfg_map.insert("source_inbound_id".to_string(), json!(p.source_inbound_id));
    if p.protocol.eq_ignore_ascii_case("shadowsocks") {
        let method = if p.ss_method.trim().is_empty() {
            inboundcfg::default_ss_method().to_string()
        } else {
            p.ss_method.trim().to_string()
        };
        cfg_map.insert("ss_method".to_string(), json!(method));
        cfg_map.insert(
            "ss_network".to_string(),
            json!(inboundcfg::normalize_ss_network(&p.transport)),
        );
        cfg_map.insert("transport".to_string(), json!("tcp"));
    }
    let mut row = Outbound {
        id: p.id,
        node_uuid: p.node_uuid,
        core: p.core,
        name: p.name,
        protocol: p.protocol,
        settings_json: Value::Object(cfg_map).to_string(),
        enabled: p.enabled.unwrap_or(false),
        ..Default::default()
    };
    st.upsert_outbound(&mut row).map_err(nodemgt_err)?;
    nodemgt_audit(state, meta, "nodemgt.outbound.upsert", &row.id, &row.name, &[]);
    nodemgt_push(state, &row.node_uuid);
    Ok(outbound_view(&row))
}

fn handle_outbound_delete(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let p: IdParam = bind_params(req).unwrap_or_default();
    let st = &state.nodemgt_store;
    let row = st.get_outbound(&p.id).map_err(nodemgt_err)?;
    st.delete_outbound(&p.id).map_err(nodemgt_err)?;
    nodemgt_audit(state, meta, "nodemgt.outbound.delete", &p.id, &row.name, &[]);
    nodemgt_push(state, &row.node_uuid);
    Ok(json!({"ok": true}))
}

fn outbound_tag(row: &Outbound) -> String {
    if !row.name.trim().is_empty() {
        row.name.trim().to_string()
    } else {
        row.id.trim().to_string()
    }
}

async fn handle_outbound_test(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let p: IdParam = bind_params(req)?;
    let id = p.id.trim();
    if id.is_empty() {
        return Err(JsonRpcError::new(INVALID_PARAMS, "id is required", None));
    }
    let st = &state.nodemgt_store;
    let out = st.get_outbound(id).map_err(nodemgt_err)?;
    let tag = outbound_tag(&out);
    if !out.enabled {
        return Ok(json!({
            "ok": false,
            "error": "outbound is disabled",
            "outbound_id": out.id,
            "node_uuid": out.node_uuid,
            "core": out.core,
            "tag": tag,
        }));
    }
    let probe_core = st.resolve_probe_core(&out);
    let res = state
        .nodemgt_control
        .probe_outbound(&out.node_uuid, &probe_core, &tag, NODEMGT_PROBE_RPC_TIMEOUT)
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

// ============================================================================
// Routes (3)
// ============================================================================

fn route_view(row: &Route) -> Value {
    let parsed: Value = serde_json::from_str(&row.rule_json).unwrap_or(Value::Null);
    let get_str = |k: &str| -> String {
        parsed
            .get(k)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let primary = get_str("primary_outbound_id");
    let outbound = if !primary.trim().is_empty() {
        primary.trim().to_string()
    } else {
        get_str("outbound_id")
    };
    let strategy = if get_str("strategy").trim().eq_ignore_ascii_case("failover") {
        "failover"
    } else {
        "none"
    };
    let backup_direct = parsed
        .get("backup_direct")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let fallback_direct = parsed
        .get("fallback_direct")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let backup = if strategy == "failover" && backup_direct {
        "direct".to_string()
    } else {
        get_str("backup_outbound_id").trim().to_string()
    };
    let user_ids = parse_route_user_ids_value(parsed.get("user_ids")).unwrap_or_default();
    json!({
        "id": row.id,
        "node_uuid": row.node_uuid,
        "name": row.name,
        "priority": row.priority,
        "enabled": row.enabled,
        "revision": row.revision,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
        "inbound_id": get_str("inbound_id"),
        "outbound_id": outbound,
        "backup_outbound_id": backup,
        "strategy": strategy,
        "backup_direct": strategy == "failover" && backup_direct,
        "fallback_direct": strategy == "failover" && fallback_direct && !backup_direct,
        "domain": get_str("domain"),
        "ip": get_str("ip"),
        "network": get_str("network"),
        "protocol": get_str("protocol"),
        "port": get_str("port"),
        "source": get_str("source"),
        "user_ids": user_ids,
        "chain_managed": bool_from_json_val(parsed.get("chain_managed")),
        "rule_json": row.rule_json,
    })
}

fn handle_route_list(state: &AppState, req: &JsonRpcRequest) -> Result<Value, JsonRpcError> {
    let p: NodeFilterParam = bind_params(req).unwrap_or_default();
    let rows = state
        .nodemgt_store
        .list_routes(&p.node_uuid)
        .map_err(nodemgt_err)?;
    Ok(Value::Array(rows.iter().map(route_view).collect()))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RouteUpsertParams {
    id: String,
    node_uuid: String,
    name: String,
    priority: i32,
    enabled: bool,
    inbound_id: String,
    outbound_id: String,
    backup_outbound_id: String,
    strategy: String,
    domain: String,
    ip: String,
    network: String,
    protocol: String,
    port: String,
    source: String,
    user_ids: Option<Value>,
    backup_direct: Option<bool>,
    fallback_direct: Option<bool>,
}

fn handle_route_upsert(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let p: RouteUpsertParams = bind_params(req)?;
    if p.name.trim().is_empty() || p.node_uuid.trim().is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "name and node required",
            None,
        ));
    }
    if p.outbound_id.trim().is_empty() {
        return Err(JsonRpcError::new(INVALID_PARAMS, "outbound required", None));
    }
    let user_ids = parse_route_user_ids_value(p.user_ids.as_ref()).map_err(nodemgt_err)?;
    let backup_direct = match p.backup_direct {
        Some(v) => v,
        None => p.backup_outbound_id.trim().eq_ignore_ascii_case("direct"),
    };
    let fallback_direct = p.fallback_direct.unwrap_or(false);
    let mut rule = Map::new();
    rule.insert("inbound_id".to_string(), json!(p.inbound_id));
    rule.insert("outbound_id".to_string(), json!(p.outbound_id));
    rule.insert("primary_outbound_id".to_string(), json!(p.outbound_id));
    rule.insert("backup_outbound_id".to_string(), json!(p.backup_outbound_id));
    rule.insert("strategy".to_string(), json!(p.strategy));
    rule.insert("backup_direct".to_string(), json!(backup_direct));
    rule.insert("fallback_direct".to_string(), json!(fallback_direct));
    rule.insert("domain".to_string(), json!(p.domain));
    rule.insert("ip".to_string(), json!(p.ip));
    rule.insert("network".to_string(), json!(p.network));
    rule.insert("protocol".to_string(), json!(p.protocol));
    rule.insert("port".to_string(), json!(p.port));
    rule.insert("source".to_string(), json!(p.source));
    if !user_ids.is_empty() {
        rule.insert("user_ids".to_string(), json!(user_ids));
    }
    let mut row = Route {
        id: p.id,
        node_uuid: p.node_uuid,
        name: p.name,
        priority: p.priority,
        rule_json: Value::Object(rule).to_string(),
        enabled: p.enabled,
        ..Default::default()
    };
    let st = &state.nodemgt_store;
    st.upsert_user_route(&mut row).map_err(nodemgt_err)?;
    let saved = st.get_route(&row.id).unwrap_or(row);
    nodemgt_audit(state, meta, "nodemgt.route.upsert", &saved.id, &saved.name, &[]);
    let mut view = route_view(&saved);
    if let Value::Object(ref mut map) = view {
        match nodemgt_enqueue_apply(state, &saved.node_uuid) {
            Ok(op_id) => {
                if !op_id.is_empty() {
                    map.insert("operation_id".to_string(), json!(op_id));
                    map.insert("delivery_status".to_string(), json!("saved"));
                }
            }
            Err(err) => {
                map.insert("delivery_status".to_string(), json!("enqueue_failed"));
                map.insert("last_error".to_string(), json!(err.to_string()));
            }
        }
    }
    Ok(view)
}

fn handle_route_delete(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let p: IdParam = bind_params(req).unwrap_or_default();
    let st = &state.nodemgt_store;
    let row = st.get_route(&p.id).map_err(nodemgt_err)?;
    st.delete_route(&p.id).map_err(nodemgt_err)?;
    nodemgt_audit(state, meta, "nodemgt.route.delete", &p.id, &row.name, &[]);
    nodemgt_push(state, &row.node_uuid);
    Ok(json!({"ok": true}))
}

// ============================================================================
// Chains (4)
// ============================================================================

fn handle_chain_list(state: &AppState, req: &JsonRpcRequest) -> Result<Value, JsonRpcError> {
    let p: NodeFilterParam = bind_params(req).unwrap_or_default();
    let rows = state
        .nodemgt_store
        .list_chain_views(&p.node_uuid)
        .map_err(nodemgt_err)?;
    serde_json::to_value(rows).map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e.to_string(), None))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ChainUpsertParams {
    id: String,
    name: String,
    strategy: String,
    backup_direct: Option<bool>,
    fallback_direct: Option<bool>,
    landing_inbound_id: String,
    landing_inbound_ids: Vec<String>,
    source_inbound_ids: Vec<String>,
    enabled: Option<bool>,
}

fn handle_chain_upsert(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let p: ChainUpsertParams = bind_params(req)?;
    let mut landings = p.landing_inbound_ids;
    if landings.is_empty() && !p.landing_inbound_id.trim().is_empty() {
        landings.push(p.landing_inbound_id);
    }
    let (view, nodes) = state
        .nodemgt_store
        .upsert_chain(ChainUpsert {
            id: p.id.clone(),
            name: p.name.clone(),
            strategy: p.strategy,
            backup_direct: p.backup_direct,
            fallback_direct: p.fallback_direct,
            landing_inbound_ids: landings,
            source_inbound_ids: p.source_inbound_ids,
            enabled: p.enabled,
        })
        .map_err(nodemgt_err)?;
    nodemgt_audit(
        state,
        meta,
        "nodemgt.chain.upsert",
        &view.chain.id,
        p.name.trim(),
        &[],
    );
    nodemgt_push_nodes(state, &nodes);
    serde_json::to_value(view).map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e.to_string(), None))
}

fn handle_chain_delete(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let p: IdParam = bind_params(req).unwrap_or_default();
    let st = &state.nodemgt_store;
    let row = st.get_chain_view(&p.id).map_err(nodemgt_err)?;
    let nodes = st.delete_chain(&p.id).map_err(nodemgt_err)?;
    nodemgt_audit(state, meta, "nodemgt.chain.delete", &p.id, &row.chain.name, &[]);
    nodemgt_push_nodes(state, &nodes);
    Ok(json!({"ok": true}))
}

#[derive(Serialize)]
struct ChainHopProbeResult {
    source_node_uuid: String,
    source_names: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    landing_inbound_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    landing_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    landing_node_uuid: String,
    outbound_id: String,
    core: String,
    tag: String,
    ok: bool,
    latency_ms: i64,
    #[serde(skip_serializing_if = "is_zero_i32")]
    status_code: i32,
    #[serde(skip_serializing_if = "String::is_empty")]
    error: String,
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

fn resolve_chain_hop_outbounds(st: &NodeMgtStore, out: &Outbound) -> Vec<Outbound> {
    let proto = out.protocol.trim().to_ascii_lowercase();
    if proto != "urltest" && proto != "failover" {
        return vec![out.clone()];
    }
    let parsed: Value = serde_json::from_str(&out.settings_json).unwrap_or(Value::Null);
    let mut members = Vec::new();
    if let Some(arr) = parsed.get("member_ids").and_then(Value::as_array) {
        for item in arr {
            if let Some(mid) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                if let Ok(m) = st.get_outbound(mid) {
                    members.push(m);
                }
            }
        }
    }
    if members.is_empty() {
        vec![out.clone()]
    } else {
        members
    }
}

fn outbound_landing_inbound_id(out: &Outbound) -> String {
    if out.settings_json.trim().is_empty() {
        return String::new();
    }
    serde_json::from_str::<Value>(&out.settings_json)
        .ok()
        .and_then(|v| {
            v.get("landing_inbound_id")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_default()
}

async fn handle_chain_test(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let p: IdParam = bind_params(req)?;
    let id = p.id.trim();
    if id.is_empty() {
        return Err(JsonRpcError::new(INVALID_PARAMS, "id is required", None));
    }
    let st = &state.nodemgt_store;
    let view = st.get_chain_view(id).map_err(nodemgt_err)?;
    if !view.chain.enabled {
        return Ok(json!({
            "ok": false,
            "error": "chain is disabled",
            "chain_id": view.chain.id,
            "passed_count": 0,
            "total_count": 0,
            "results": [],
        }));
    }

    let landing_by_id: HashMap<String, ChainLandingView> = view
        .landings
        .iter()
        .map(|l| (l.landing_inbound_id.clone(), l.clone()))
        .collect();

    struct HopTarget {
        source_node_uuid: String,
        source_names: Vec<String>,
        landing_inbound_id: String,
        landing_name: String,
        landing_node_uuid: String,
        outbound: Outbound,
    }
    let mut targets: Vec<HopTarget> = Vec::new();
    let mut index_by_key: HashMap<String, usize> = HashMap::new();

    for src in &view.sources {
        if src.outbound_id.trim().is_empty() {
            continue;
        }
        let Ok(root_out) = st.get_outbound(&src.outbound_id) else {
            continue;
        };
        for hop_out in resolve_chain_hop_outbounds(st, &root_out) {
            let key = format!("{}::{}", hop_out.node_uuid, hop_out.id);
            if let Some(&idx) = index_by_key.get(&key) {
                if !src.source_name.is_empty() {
                    targets[idx].source_names.push(src.source_name.clone());
                }
                continue;
            }
            let mut landing_id = outbound_landing_inbound_id(&hop_out);
            let mut landing = landing_by_id.get(&landing_id).cloned().unwrap_or_default();
            if landing.landing_inbound_id.is_empty() && view.landings.len() == 1 {
                landing = view.landings[0].clone();
                landing_id = landing.landing_inbound_id.clone();
            }
            let mut source_names = Vec::new();
            if !src.source_name.is_empty() {
                source_names.push(src.source_name.clone());
            }
            index_by_key.insert(key, targets.len());
            targets.push(HopTarget {
                source_node_uuid: hop_out.node_uuid.clone(),
                source_names,
                landing_inbound_id: landing_id,
                landing_name: landing.landing_name,
                landing_node_uuid: landing.landing_node_uuid,
                outbound: hop_out,
            });
        }
    }

    if targets.is_empty() {
        return Ok(json!({
            "ok": false,
            "error": "no forward hops configured",
            "chain_id": view.chain.id,
            "passed_count": 0,
            "total_count": 0,
            "results": [],
        }));
    }

    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CHAIN_HOP_PROBES));
    let mut handles = Vec::with_capacity(targets.len());
    for target in targets {
        let sem = Arc::clone(&sem);
        let ctrl = Arc::clone(&state.nodemgt_control);
        let store = Arc::clone(&state.nodemgt_store);
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            let tag = outbound_tag(&target.outbound);
            let res = if !target.outbound.enabled {
                OutboundProbeResult {
                    ok: false,
                    error: "outbound is disabled".to_string(),
                    ..Default::default()
                }
            } else {
                let probe_core = store.resolve_probe_core(&target.outbound);
                ctrl.probe_outbound(
                    &target.outbound.node_uuid,
                    &probe_core,
                    &tag,
                    NODEMGT_PROBE_RPC_TIMEOUT,
                )
                .await
            };
            ChainHopProbeResult {
                source_node_uuid: target.source_node_uuid,
                source_names: target.source_names,
                landing_inbound_id: target.landing_inbound_id,
                landing_name: target.landing_name,
                landing_node_uuid: target.landing_node_uuid,
                outbound_id: target.outbound.id,
                core: target.outbound.core,
                tag,
                ok: res.ok,
                latency_ms: res.latency_ms,
                status_code: res.status_code,
                error: res.error,
            }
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
    let mut first_err = String::new();
    for r in &results {
        node_any_ok.entry(r.source_node_uuid.clone()).or_insert(false);
        if r.ok {
            passed += 1;
            node_any_ok.insert(r.source_node_uuid.clone(), true);
            if r.latency_ms > 0 && (min_latency == 0 || r.latency_ms < min_latency) {
                min_latency = r.latency_ms;
            }
        } else if first_err.is_empty() && !r.error.is_empty() {
            first_err = r.error.clone();
        }
    }

    let mut overall_ok = passed == results.len();
    let strategy = view.chain.strategy.trim().to_ascii_lowercase();
    if strategy == "failover" || strategy == "urltest" {
        overall_ok = !node_any_ok.is_empty() && node_any_ok.values().all(|&ok| ok);
    }

    let mut resp = Map::new();
    resp.insert("ok".to_string(), json!(overall_ok));
    resp.insert("chain_id".to_string(), json!(view.chain.id));
    resp.insert("passed_count".to_string(), json!(passed));
    resp.insert("total_count".to_string(), json!(results.len()));
    resp.insert("min_latency_ms".to_string(), json!(min_latency));
    resp.insert("results".to_string(), json!(results));
    if !overall_ok && !first_err.is_empty() {
        resp.insert("error".to_string(), json!(first_err));
    }
    Ok(Value::Object(resp))
}

// ============================================================================
// Users & Credentials (8)
// ============================================================================

fn handle_user_list(state: &AppState, req: &JsonRpcRequest) -> Result<Value, JsonRpcError> {
    let p: NodeFilterParam = bind_params(req).unwrap_or_default();
    let rows = state
        .nodemgt_store
        .list_user_views(&p.node_uuid)
        .map_err(nodemgt_err)?;
    serde_json::to_value(rows).map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e.to_string(), None))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct UserUpsertParams {
    id: String,
    node_uuid: String,
    username: String,
    display_name: String,
    kind: String,
    status: String,
    flow: String,
    quota_bytes: i64,
    used_bytes: i64,
    rate_limit_bps: i64,
    device_limit: i32,
    shared_pool_id: String,
    traffic_reset_day: i32,
    traffic_reset_cycle: String,
    #[serde(default, deserialize_with = "deserialize_present_value")]
    expires_at: Option<Value>,
    inbound_ids: Vec<String>,
    plan_id: String,
    extra_links: Option<Vec<UserExtraLink>>,
}

fn deserialize_present_value<'de, D>(de: D) -> Result<Option<Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Value::deserialize(de).map(Some)
}

fn parse_optional_json_time(val: Option<&Value>) -> Result<(Option<DateTime<Utc>>, bool), String> {
    match val {
        None => Ok((None, false)),
        Some(Value::Null) => Ok((None, true)),
        Some(Value::String(s)) => {
            let dt = DateTime::parse_from_rfc3339(s.trim())
                .map_err(|_| "invalid expires_at".to_string())?
                .with_timezone(&Utc);
            Ok((Some(dt), true))
        }
        _ => Err("invalid expires_at".to_string()),
    }
}

fn handle_user_upsert(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let p: UserUpsertParams = bind_params(req)?;
    let reset_day = p.traffic_reset_day;
    if !(0..=31).contains(&reset_day) {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "traffic_reset_day must be 0-31",
            None,
        ));
    }
    let (expires, expires_set) = parse_optional_json_time(p.expires_at.as_ref())
        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;

    let st = &state.nodemgt_store;
    let is_new = p.id.trim().is_empty();
    let before = if !is_new {
        st.node_ids_for_user(&p.id).unwrap_or_default()
    } else {
        Vec::new()
    };
    let had_plan = if !is_new {
        st.list_assignments(&p.id)
            .map(|a| !a.is_empty())
            .unwrap_or(false)
    } else {
        false
    };

    let mut user_row = NodeUser {
        id: p.id.clone(),
        node_uuid: p.node_uuid.clone(),
        username: p.username.clone(),
        display_name: p.display_name.clone(),
        kind: p.kind.clone(),
        status: p.status.clone(),
        flow: p.flow.clone(),
        quota_bytes: p.quota_bytes,
        used_bytes: p.used_bytes,
        rate_limit_bps: p.rate_limit_bps,
        device_limit: p.device_limit,
        shared_pool_id: p.shared_pool_id.clone(),
        traffic_reset_day: reset_day,
        traffic_reset_cycle: p.traffic_reset_cycle.clone(),
        ..Default::default()
    };

    let mut issued_secret = String::new();
    st.with_tx(|conn| {
        if !p.inbound_ids.is_empty() {
            let inbounds = list_inbounds_conn(conn, "")?;
            if let Some(first) = inbounds.iter().find(|r| r.id == p.inbound_ids[0]) {
                user_row.node_uuid = first.node_uuid.clone();
            }
        }
        let plan_id = p.plan_id.trim();
        if !plan_id.is_empty() && user_row.rate_limit_bps <= 0 {
            if let Ok(plan) = get_plan_conn(conn, plan_id) {
                user_row.rate_limit_bps = plan.rate_limit_bps;
            }
        }
        save_user_profile_conn(conn, &mut user_row)?;
        replace_grants_conn(conn, &user_row.id, &p.inbound_ids)?;
        if !plan_id.is_empty() {
            let asg = list_assignments_conn(conn, &user_row.id).unwrap_or_default();
            if asg.is_empty() || asg[0].plan_id != plan_id {
                assign_conn(conn, &user_row.id, plan_id, "", Utc::now())?;
            }
        } else if had_plan {
            unassign_conn(conn, &user_row.id, "")?;
        }
        let expiry = if expires_set {
            expires
        } else {
            get_user_conn(conn, &user_row.id)
                .ok()
                .and_then(|u| u.expires_at)
        };
        set_user_expiry_and_reset_conn(conn, &user_row.id, expiry, reset_day, Utc::now())?;
        let _ = ensure_subscription_conn(conn, &user_row.id)?;
        if let Some(ref extra_links) = p.extra_links {
            replace_user_extra_links_conn(conn, &user_row.id, extra_links)?;
        }
        if is_new {
            let (_, secret) = issue_credential_conn(conn, &user_row.id, "uuid", "", None)?;
            issued_secret = secret;
        }
        Ok(())
    })
    .map_err(nodemgt_err)?;

    nodemgt_audit(
        state,
        meta,
        "nodemgt.user.upsert",
        &user_row.id,
        &user_row.username,
        &[],
    );
    let after = st.node_ids_for_user(&user_row.id).unwrap_or_default();
    let mut push_nodes = before;
    push_nodes.extend(after);
    nodemgt_push_nodes(state, &push_nodes);

    match st.get_user_view(&user_row.id) {
        Ok(view) => {
            let mut val = serde_json::to_value(view)
                .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e.to_string(), None))?;
            if !issued_secret.is_empty() {
                if let Value::Object(ref mut map) = val {
                    map.insert("secret".to_string(), json!(issued_secret));
                }
            }
            Ok(val)
        }
        Err(_) => Ok(json!({"id": user_row.id, "secret": issued_secret})),
    }
}

fn handle_user_clear_ips(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let p: IdParam = bind_params(req).unwrap_or_default();
    let st = &state.nodemgt_store;
    let _ = st.get_user(&p.id).map_err(nodemgt_err)?;
    st.clear_user_ips(&p.id).map_err(nodemgt_err)?;
    let nodes = st.node_ids_for_user(&p.id).unwrap_or_default();
    if !nodes.is_empty() {
        let payload = json!({"user_ids": [&p.id]}).to_string();
        for node_uuid in &nodes {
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
            let _ = st.enqueue_command(&mut cmd);
        }
        nodemgt_push_nodes(state, &nodes);
    }
    let label = nodemgt_user_label(st, &p.id);
    nodemgt_audit(state, meta, "nodemgt.user.clearIPs", &p.id, &label, &[]);
    Ok(json!({"ok": true}))
}

fn handle_user_delete(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let p: IdParam = bind_params(req).unwrap_or_default();
    let st = &state.nodemgt_store;
    let user = st.get_user(&p.id).map_err(nodemgt_err)?;
    let mut nodes = st.node_ids_for_user(&p.id).unwrap_or_default();
    st.delete_user(&p.id).map_err(nodemgt_err)?;
    nodemgt_audit(
        state,
        meta,
        "nodemgt.user.delete",
        &p.id,
        &user.username,
        &[],
    );
    nodes.push(user.node_uuid);
    nodemgt_push_nodes(state, &nodes);
    Ok(json!({"ok": true}))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct UserSetStatusParams {
    id: String,
    status: String,
    operation_id: String,
}

fn handle_user_set_status(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let p: UserSetStatusParams = bind_params(req).unwrap_or_default();
    if p.status == USER_DISABLED {
        state
            .nodemgt_ops
            .disable(&nodemgt_actor(meta), &p.id, &p.operation_id)
            .map_err(nodemgt_err)?;
    } else {
        state
            .nodemgt_store
            .set_user_status(&p.id, &p.status)
            .map_err(nodemgt_err)?;
    }
    let user = state.nodemgt_store.get_user(&p.id).map_err(nodemgt_err)?;
    nodemgt_audit(
        state,
        meta,
        "nodemgt.user.setStatus",
        &user.id,
        &user.username,
        &[("status", &p.status)],
    );
    nodemgt_push_user(state, &user.id);
    serde_json::to_value(user).map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e.to_string(), None))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CredentialIssueParams {
    user_id: String,
    kind: String,
    secret: String,
}

fn handle_credential_issue(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let p: CredentialIssueParams = bind_params(req).unwrap_or_default();
    let st = &state.nodemgt_store;
    let kind = if p.kind.trim().is_empty() {
        "uuid"
    } else {
        p.kind.trim()
    };
    if p.secret.trim().is_empty() {
        if let Ok(creds) = st.list_credentials(&p.user_id) {
            for cred in creds {
                if !cred.enabled || !cred.kind.eq_ignore_ascii_case(kind) {
                    continue;
                }
                if let Ok(plain) = secretcrypt::decrypt(&cred.secret_material) {
                    if !plain.trim().is_empty() {
                        return Ok(json!({"credential": cred, "secret": plain}));
                    }
                }
            }
        }
    }
    let (cred, secret) = st
        .issue_credential(&p.user_id, kind, &p.secret, None)
        .map_err(nodemgt_err)?;
    let label = nodemgt_user_label(st, &p.user_id);
    nodemgt_audit(state, meta, "nodemgt.credential.issue", &cred.id, &label, &[]);
    nodemgt_push_user(state, &p.user_id);
    Ok(json!({"credential": cred, "secret": secret}))
}

fn handle_credential_rotate(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let p: IdParam = bind_params(req).unwrap_or_default();
    let st = &state.nodemgt_store;
    let (cred, secret) = st.rotate_credential(&p.id).map_err(nodemgt_err)?;
    let label = nodemgt_user_label(st, &cred.user_id);
    nodemgt_audit(state, meta, "nodemgt.credential.rotate", &cred.id, &label, &[]);
    nodemgt_push_user(state, &cred.user_id);
    Ok(json!({"credential": cred, "secret": secret}))
}

fn handle_credential_revoke(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let p: IdParam = bind_params(req).unwrap_or_default();
    let st = &state.nodemgt_store;
    let cred = st.get_credential(&p.id).map_err(nodemgt_err)?;
    st.revoke_credential(&p.id).map_err(nodemgt_err)?;
    let label = nodemgt_user_label(st, &cred.user_id);
    nodemgt_audit(state, meta, "nodemgt.credential.revoke", &p.id, &label, &[]);
    nodemgt_push_user(state, &cred.user_id);
    Ok(json!({"ok": true}))
}

// ============================================================================
// Plans & Assignments (7)
// ============================================================================

fn handle_plan_list(state: &AppState) -> Result<Value, JsonRpcError> {
    let rows = state.nodemgt_store.list_plans().map_err(nodemgt_err)?;
    serde_json::to_value(rows).map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e.to_string(), None))
}

fn handle_plan_upsert(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let mut row: Plan = bind_params(req)?;
    let st = &state.nodemgt_store;
    let prev_duration = if !row.id.trim().is_empty() {
        st.get_plan(&row.id).map(|p| p.duration_days).unwrap_or(0)
    } else {
        0
    };
    st.upsert_plan(&mut row).map_err(nodemgt_err)?;
    let affected = state
        .nodemgt_ops
        .apply_plan_to_assignees(&nodemgt_actor(meta), &row.id, "", Some(Utc::now()), prev_duration)
        .map_err(nodemgt_err)?;
    for user_id in affected {
        nodemgt_push_user(state, &user_id);
    }
    nodemgt_audit(state, meta, "nodemgt.plan.upsert", &row.id, &row.name, &[]);
    serde_json::to_value(row).map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e.to_string(), None))
}

fn handle_plan_delete(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let p: IdParam = bind_params(req).unwrap_or_default();
    let st = &state.nodemgt_store;
    let plan = st.get_plan(&p.id).map_err(nodemgt_err)?;
    let affected = state
        .nodemgt_ops
        .unassign_plan(&nodemgt_actor(meta), &p.id, "")
        .map_err(nodemgt_err)?;
    for user_id in affected {
        nodemgt_push_user(state, &user_id);
    }
    st.delete_plan(&p.id).map_err(nodemgt_err)?;
    nodemgt_audit(state, meta, "nodemgt.plan.delete", &p.id, &plan.name, &[]);
    Ok(json!({"ok": true}))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct AssignParams {
    user_id: String,
    plan_id: String,
    operation_id: String,
}

fn handle_assign(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let p: AssignParams = bind_params(req).unwrap_or_default();
    let asg = state
        .nodemgt_ops
        .assign(&nodemgt_actor(meta), &p.user_id, &p.plan_id, &p.operation_id, Utc::now())
        .map_err(nodemgt_err)?;
    let label = nodemgt_user_label(&state.nodemgt_store, &p.user_id);
    nodemgt_audit(
        state,
        meta,
        "nodemgt.assign",
        &p.user_id,
        &label,
        &[("plan", &p.plan_id)],
    );
    nodemgt_push_user(state, &p.user_id);
    serde_json::to_value(asg).map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e.to_string(), None))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RenewParams {
    user_id: String,
    operation_id: String,
}

fn handle_renew(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let p: RenewParams = bind_params(req).unwrap_or_default();
    let asg = state
        .nodemgt_ops
        .renew(&nodemgt_actor(meta), &p.user_id, &p.operation_id, Utc::now())
        .map_err(nodemgt_err)?;
    let label = nodemgt_user_label(&state.nodemgt_store, &p.user_id);
    nodemgt_audit(state, meta, "nodemgt.renew", &p.user_id, &label, &[]);
    nodemgt_push_user(state, &p.user_id);
    serde_json::to_value(asg).map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e.to_string(), None))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct TopupParams {
    user_id: String,
    operation_id: String,
    extra_bytes: i64,
}

fn handle_topup(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let p: TopupParams = bind_params(req).unwrap_or_default();
    state
        .nodemgt_ops
        .topup(&nodemgt_actor(meta), &p.user_id, &p.operation_id, p.extra_bytes)
        .map_err(nodemgt_err)?;
    let label = nodemgt_user_label(&state.nodemgt_store, &p.user_id);
    let bytes_str = p.extra_bytes.to_string();
    nodemgt_audit(
        state,
        meta,
        "nodemgt.topup",
        &p.user_id,
        &label,
        &[("bytes", &bytes_str)],
    );
    nodemgt_push_user(state, &p.user_id);
    Ok(json!({"ok": true}))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ModifyParams {
    user_id: String,
    operation_id: String,
    quota_bytes: Option<i64>,
    rate_limit_bps: Option<i64>,
    device_limit: Option<i32>,
    expires_at: Option<DateTime<Utc>>,
}

fn handle_modify(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let p: ModifyParams = bind_params(req).unwrap_or_default();
    state
        .nodemgt_ops
        .modify(
            &nodemgt_actor(meta),
            &p.user_id,
            &p.operation_id,
            p.quota_bytes,
            p.rate_limit_bps,
            p.device_limit,
            p.expires_at,
        )
        .map_err(nodemgt_err)?;
    let label = nodemgt_user_label(&state.nodemgt_store, &p.user_id);
    nodemgt_audit(state, meta, "nodemgt.modify", &p.user_id, &label, &[]);
    nodemgt_push_user(state, &p.user_id);
    Ok(json!({"ok": true}))
}

// ============================================================================
// Certs & Root Certs (9)
// ============================================================================

fn handle_cert_list(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let p: NodeFilterParam = bind_params(req).unwrap_or_default();
    let rows = state
        .nodemgt_store
        .list_certs(&p.node_uuid)
        .map_err(nodemgt_err)?;
    serde_json::to_value(rows).map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e.to_string(), None))
}

fn root_cert_view(row: &RootCertificate) -> Value {
    json!({
        "id": row.id,
        "domain": row.domain,
        "fingerprint": row.fingerprint,
        "issuer": row.issuer,
        "not_after": row.not_after,
        "auto_renew": row.auto_renew,
        "status": row.status,
        "last_error": row.last_error,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    })
}

fn handle_root_cert_list(state: &AppState, meta: &ContextMeta) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let rows = state.nodemgt_store.list_root_certs().map_err(nodemgt_err)?;
    Ok(Value::Array(rows.iter().map(root_cert_view).collect()))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RootCertIssueParams {
    id: String,
    domain: String,
    test_ca: bool,
    sync: bool,
}

async fn handle_root_cert_issue(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let p: RootCertIssueParams = bind_params(req).unwrap_or_default();
    if p.domain.trim().is_empty() {
        return Err(JsonRpcError::new(INVALID_PARAMS, "domain required", None));
    }
    cert::validate_domain(&p.domain).map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
    let domain = cert::root_domain(&p.domain);
    if domain.is_empty() {
        return Err(JsonRpcError::new(INVALID_PARAMS, "domain required", None));
    }
    cert::validate_domain(&domain).map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
    let st = &state.nodemgt_store;
    if !p.test_ca {
        let token = st.get_setting("cf_api_token").unwrap_or_default();
        let email = st.get_setting("acme_email").unwrap_or_default();
        if token.trim().is_empty() {
            return Err(JsonRpcError::new(
                INVALID_PARAMS,
                "cloudflare api token missing",
                None,
            ));
        }
        if email.trim().is_empty() {
            return Err(JsonRpcError::new(
                INVALID_PARAMS,
                "acme email required",
                None,
            ));
        }
    }
    let mut row = if !p.id.is_empty() {
        if let Ok(mut ex) = st.get_root_cert(&p.id) {
            ex.domain = domain.clone();
            ex.status = CERT_PENDING.to_string();
            ex.last_error.clear();
            ex
        } else {
            RootCertificate {
                id: p.id.clone(),
                domain: domain.clone(),
                status: CERT_PENDING.to_string(),
                ..Default::default()
            }
        }
    } else if let Ok(mut ex) = st.get_root_cert_by_domain(&domain) {
        ex.status = CERT_PENDING.to_string();
        ex.last_error.clear();
        ex
    } else {
        RootCertificate {
            domain: domain.clone(),
            status: CERT_PENDING.to_string(),
            ..Default::default()
        }
    };
    st.upsert_root_cert(&mut row).map_err(nodemgt_err)?;
    nodemgt_audit(state, meta, "nodemgt.root_cert.issue", &row.id, &domain, &[]);
    if p.sync || p.test_ca {
        state
            .nodemgt_control
            .issue_root_cert(&mut row, p.test_ca)
            .await
            .map_err(nodemgt_err)?;
        let latest = st.get_root_cert(&row.id).unwrap_or(row);
        return Ok(root_cert_view(&latest));
    }
    let ctrl = Arc::clone(&state.nodemgt_control);
    let store = Arc::clone(&state.nodemgt_store);
    let id = row.id.clone();
    let test_ca = p.test_ca;
    tokio::spawn(async move {
        if let Ok(mut r) = store.get_root_cert(&id) {
            let res =
                tokio::time::timeout(Duration::from_secs(360), ctrl.issue_root_cert(&mut r, test_ca))
                    .await;
            match res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => log::warn("nodemgt", &format!("root cert issue {id}: {e}")),
                Err(_) => log::warn("nodemgt", &format!("root cert issue {id}: timed out")),
            }
        }
    });
    Ok(root_cert_view(&row))
}

fn handle_root_cert_delete(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let p: IdParam = bind_params(req).unwrap_or_default();
    if p.id.trim().is_empty() {
        return Err(JsonRpcError::new(INVALID_PARAMS, "id required", None));
    }
    let st = &state.nodemgt_store;
    let row = st.get_root_cert(&p.id).map_err(nodemgt_err)?;
    st.delete_root_cert(&p.id).map_err(nodemgt_err)?;
    nodemgt_audit(
        state,
        meta,
        "nodemgt.root_cert.delete",
        &p.id,
        &row.domain,
        &[],
    );
    Ok(json!({"ok": true}))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SetAutoRenewParams {
    id: String,
    auto_renew: bool,
}

fn handle_root_cert_set_auto_renew(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let p: SetAutoRenewParams = bind_params(req).unwrap_or_default();
    if p.id.trim().is_empty() {
        return Err(JsonRpcError::new(INVALID_PARAMS, "id required", None));
    }
    let st = &state.nodemgt_store;
    let mut row = st.get_root_cert(&p.id).map_err(nodemgt_err)?;
    row.auto_renew = p.auto_renew;
    st.upsert_root_cert(&mut row).map_err(nodemgt_err)?;
    nodemgt_audit(
        state,
        meta,
        "nodemgt.root_cert.set_auto_renew",
        &row.id,
        &row.domain,
        &[],
    );
    Ok(root_cert_view(&row))
}

fn handle_cert_set_auto_renew(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let p: SetAutoRenewParams = bind_params(req).unwrap_or_default();
    if p.id.trim().is_empty() {
        return Err(JsonRpcError::new(INVALID_PARAMS, "id required", None));
    }
    let st = &state.nodemgt_store;
    let mut row = st.get_cert(&p.id).map_err(nodemgt_err)?;
    row.auto_renew = p.auto_renew;
    st.upsert_cert(&mut row).map_err(nodemgt_err)?;
    nodemgt_audit(
        state,
        meta,
        "nodemgt.cert.set_auto_renew",
        &row.id,
        &row.domain,
        &[],
    );
    serde_json::to_value(row).map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e.to_string(), None))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CertRequestParams {
    id: String,
    node_uuid: String,
    domain: String,
    root_cert_id: String,
    share_domain: String,
    cover_wildcard: Option<bool>,
    csr_pem: String,
    test_ca: bool,
    source: String,
    cert_path: String,
    key_path: String,
}

async fn handle_cert_request(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let p: CertRequestParams = bind_params(req).unwrap_or_default();
    if p.node_uuid.trim().is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "domain and node required",
            None,
        ));
    }
    let st = &state.nodemgt_store;
    let mut source = p.source.trim().to_ascii_lowercase();
    if source.is_empty() && !p.root_cert_id.trim().is_empty() {
        source = CERT_SOURCE_ROOT.to_string();
    }
    if source.is_empty() && (!p.cert_path.trim().is_empty() || !p.key_path.trim().is_empty()) {
        source = CERT_SOURCE_FILE.to_string();
    }

    if source == CERT_SOURCE_ROOT {
        if p.share_domain.trim().is_empty() {
            return Err(JsonRpcError::new(
                INVALID_PARAMS,
                "subdomain required",
                None,
            ));
        }
        cert::validate_domain(&p.share_domain)
            .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
        let root = st.get_root_cert(&p.root_cert_id).map_err(nodemgt_err)?;
        let mut row = if !p.id.is_empty() {
            if let Ok(mut ex) = st.get_cert(&p.id) {
                ex.node_uuid = p.node_uuid.clone();
                ex
            } else {
                Certificate {
                    id: p.id.clone(),
                    node_uuid: p.node_uuid.clone(),
                    ..Default::default()
                }
            }
        } else {
            Certificate {
                node_uuid: p.node_uuid.clone(),
                ..Default::default()
            }
        };
        state
            .nodemgt_control
            .deploy_root_to_node(&root, &mut row, &p.share_domain)
            .map_err(nodemgt_err)?;
        nodemgt_audit(
            state,
            meta,
            "nodemgt.cert.deploy_root",
            &row.id,
            &row.share_domain,
            &[],
        );
        nodemgt_push(state, &row.node_uuid);
        return serde_json::to_value(row)
            .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e.to_string(), None));
    }

    if p.domain.trim().is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "domain and node required",
            None,
        ));
    }
    cert::validate_domain(&p.domain).map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
    if !p.share_domain.trim().is_empty() {
        cert::validate_domain(&p.share_domain)
            .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
    }
    let cover = p
        .cover_wildcard
        .unwrap_or_else(|| cert::default_cover_wildcard(&p.domain));
    let mut row = if !p.id.is_empty() {
        if let Ok(mut ex) = st.get_cert(&p.id) {
            ex.domain = cert::normalize_domain(&p.domain);
            ex.node_uuid = p.node_uuid.clone();
            ex.share_domain = cert::normalize_domain(&p.share_domain);
            if source != CERT_SOURCE_FILE {
                ex.cover_wildcard = cover;
            }
            if ex.status != CERT_ISSUED {
                ex.status = CERT_PENDING.to_string();
            }
            ex.last_error.clear();
            ex
        } else {
            Certificate {
                id: p.id.clone(),
                node_uuid: p.node_uuid.clone(),
                domain: cert::normalize_domain(&p.domain),
                share_domain: cert::normalize_domain(&p.share_domain),
                cover_wildcard: cover && source != CERT_SOURCE_FILE,
                status: CERT_PENDING.to_string(),
                ..Default::default()
            }
        }
    } else {
        Certificate {
            node_uuid: p.node_uuid.clone(),
            domain: cert::normalize_domain(&p.domain),
            share_domain: cert::normalize_domain(&p.share_domain),
            cover_wildcard: cover && source != CERT_SOURCE_FILE,
            status: CERT_PENDING.to_string(),
            ..Default::default()
        }
    };

    if source == CERT_SOURCE_FILE {
        row.cert_path = p.cert_path;
        row.key_path = p.key_path;
        state
            .nodemgt_control
            .bind_file_cert(&mut row)
            .map_err(nodemgt_err)?;
        nodemgt_audit(
            state,
            meta,
            "nodemgt.cert.bind_file",
            &row.id,
            &p.domain,
            &[],
        );
        return serde_json::to_value(row)
            .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e.to_string(), None));
    }

    row.source = CERT_SOURCE_ACME.to_string();
    row.cert_path.clear();
    row.key_path.clear();
    if p.csr_pem.trim().is_empty() {
        state
            .nodemgt_control
            .request_acme(&mut row, p.test_ca)
            .map_err(nodemgt_err)?;
        return serde_json::to_value(row)
            .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e.to_string(), None));
    }

    st.upsert_cert(&mut row).map_err(nodemgt_err)?;
    let issued_res = if p.test_ca {
        cert::issue_local_test_ca(&p.domain, &p.csr_pem)
    } else {
        let token = st.get_setting("cf_api_token").unwrap_or_default();
        let email = st.get_setting("acme_email").unwrap_or_default();
        cert::issue_acme(cert::Request {
            domain: row.domain.clone(),
            names: cert::issue_names(&row.domain, row.cover_wildcard),
            cover_wildcard: row.cover_wildcard,
            email,
            directory: String::new(),
            csr_pem: p.csr_pem.clone(),
            cf: cert::Cloudflare {
                api_token: token,
                ..Default::default()
            },
            dns_txt_override: None,
        })
        .await
    };
    let issued = match issued_res {
        Ok(res) => res,
        Err(e) => {
            row.status = CERT_FAILED.to_string();
            row.last_error = e.clone();
            let _ = st.upsert_cert(&mut row);
            return Err(JsonRpcError::new(INTERNAL_ERROR, e, None));
        }
    };
    state
        .nodemgt_control
        .apply_issued_cert(&mut row, &issued, &p.domain)
        .map_err(nodemgt_err)?;
    nodemgt_audit(state, meta, "nodemgt.cert.issue", &row.id, &p.domain, &[]);
    serde_json::to_value(row).map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e.to_string(), None))
}

fn handle_cert_delete(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let p: IdParam = bind_params(req).unwrap_or_default();
    if p.id.trim().is_empty() {
        return Err(JsonRpcError::new(INVALID_PARAMS, "id required", None));
    }
    let st = &state.nodemgt_store;
    let row = st.get_cert(&p.id).map_err(nodemgt_err)?;
    st.delete_cert(&p.id).map_err(nodemgt_err)?;
    nodemgt_audit(state, meta, "nodemgt.cert.delete", &p.id, &row.domain, &[]);
    nodemgt_push(state, &row.node_uuid);
    Ok(json!({"ok": true}))
}

// ============================================================================
// Subscriptions (4)
// ============================================================================

fn handle_sub_list(state: &AppState, meta: &ContextMeta) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let st = &state.nodemgt_store;
    st.hide_relay_subscriptions().map_err(nodemgt_err)?;
    let users = st.list_users("").map_err(nodemgt_err)?;
    let mut rows = st.list_subscriptions().map_err(nodemgt_err)?;
    let mut has_sub: HashSet<String> = rows.iter().map(|r| r.user_id.clone()).collect();
    let mut by_user: HashMap<String, NodeUser> = HashMap::new();
    let mut created_any = false;
    for user in users {
        if is_relay_user(&user.kind, &user.username) {
            continue;
        }
        let uid = user.id.clone();
        by_user.insert(uid.clone(), user);
        if !has_sub.contains(&uid) {
            let _ = st.ensure_subscription(&uid).map_err(nodemgt_err)?;
            has_sub.insert(uid);
            created_any = true;
        }
    }
    if created_any {
        rows = st.list_subscriptions().map_err(nodemgt_err)?;
    }
    let cfg = state.nodemgt_subhttp.load_config().map_err(nodemgt_err)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(user) = by_user.get(&row.user_id) else {
            continue;
        };
        out.push(json!({
            "id": row.id,
            "user_id": row.user_id,
            "token": row.token,
            "format": row.format,
            "auto_detect": row.auto_detect,
            "extra_urls": row.extra_urls,
            "enabled": row.enabled,
            "created_at": row.created_at,
            "updated_at": row.updated_at,
            "path": format!("{}{}", subhttp::normalize_path(&cfg.path), row.token),
            "url": subhttp::public_url(&cfg, &row.token),
            "username": user.username,
        }));
    }
    Ok(Value::Array(out))
}

fn handle_sub_upsert(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let mut row: Subscription = bind_params(req)?;
    if row.user_id.trim().is_empty() {
        return Err(JsonRpcError::new(INVALID_PARAMS, "user required", None));
    }
    let st = &state.nodemgt_store;
    if row.id.is_empty() {
        if let Ok(existing) = st.get_subscription_by_user(&row.user_id) {
            row.id = existing.id;
            if row.token.is_empty() {
                row.token = existing.token;
            }
        }
    }
    if !row.format.is_empty() {
        subhttp::normalize_client(&row.format)
            .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
    }
    st.upsert_subscription(&mut row).map_err(nodemgt_err)?;
    let label = nodemgt_user_label(st, &row.user_id);
    nodemgt_audit(
        state,
        meta,
        "nodemgt.subscription.upsert",
        &row.id,
        &label,
        &[],
    );
    serde_json::to_value(row).map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e.to_string(), None))
}

fn handle_sub_delete(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let p: IdParam = bind_params(req).unwrap_or_default();
    let st = &state.nodemgt_store;
    let row = st.get_subscription(&p.id).map_err(nodemgt_err)?;
    let name = st
        .get_user(&row.user_id)
        .ok()
        .filter(|u| !u.username.trim().is_empty())
        .map(|u| u.username)
        .unwrap_or_else(|| row.user_id.clone());
    st.delete_subscription(&p.id).map_err(nodemgt_err)?;
    nodemgt_audit(state, meta, "nodemgt.subscription.delete", &p.id, &name, &[]);
    Ok(json!({"ok": true}))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SubPreviewParams {
    id: String,
    format: String,
    target: String,
    user_agent: String,
}

async fn handle_sub_preview(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let p: SubPreviewParams = bind_params(req).unwrap_or_default();
    let list = state
        .nodemgt_store
        .list_subscriptions()
        .map_err(nodemgt_err)?;
    let Some(row) = list.into_iter().find(|r| r.id == p.id) else {
        return Err(nodemgt_err(StoreError::not_found()));
    };
    let doc = state
        .nodemgt_subhttp
        .generate(
            &row,
            GenerateRequest {
                target: p.target,
                format: p.format,
                user_agent: p.user_agent,
                template: None,
            },
        )
        .await
        .map_err(nodemgt_err)?;
    let cfg = state.nodemgt_subhttp.load_config().map_err(nodemgt_err)?;
    Ok(json!({
        "body": doc.body,
        "content_type": doc.content_type,
        "client": doc.client,
        "template_id": doc.template_id,
        "warnings": doc.warnings,
        "token": row.token,
        "path": format!("{}{}", subhttp::normalize_path(&cfg.path), row.token),
        "url": subhttp::public_url(&cfg, &row.token),
    }))
}

// ============================================================================
// Control, Diag, Settings, Nodes (7)
// ============================================================================

#[derive(Deserialize, Default)]
#[serde(default)]
struct ControlStatusParams {
    node_uuid: String,
    operation_id: String,
}

fn handle_control_status(state: &AppState, req: &JsonRpcRequest) -> Result<Value, JsonRpcError> {
    let p: ControlStatusParams = bind_params(req).unwrap_or_default();
    let st = &state.nodemgt_store;
    if !p.operation_id.trim().is_empty() {
        let cmd = st.get_command(p.operation_id.trim()).map_err(nodemgt_err)?;
        return Ok(command_view(&cmd));
    }
    if !p.node_uuid.trim().is_empty() {
        match st.latest_command_for_node(&p.node_uuid) {
            Ok(cmd) => return Ok(command_view(&cmd)),
            Err(e) if e.is_not_found() => {
                return Ok(json!({"node_uuid": p.node_uuid, "status": "not_started"}));
            }
            Err(e) => return Err(nodemgt_err(e)),
        }
    }
    let rows = st.latest_commands().map_err(nodemgt_err)?;
    Ok(Value::Array(rows.iter().map(command_view).collect()))
}

fn handle_control_sync(state: &AppState, req: &JsonRpcRequest) -> Result<Value, JsonRpcError> {
    let p: NodeFilterParam = bind_params(req).unwrap_or_default();
    state
        .nodemgt_control
        .push_pending(&p.node_uuid)
        .map_err(nodemgt_err)?;
    Ok(json!({"ok": true}))
}

fn handle_diag_status(state: &AppState, req: &JsonRpcRequest) -> Result<Value, JsonRpcError> {
    let p: NodeFilterParam = bind_params(req).unwrap_or_default();
    let st = &state.nodemgt_store;
    let pending = st.pending_commands(&p.node_uuid).map_err(nodemgt_err)?;
    let latest = st.latest_commands().map_err(nodemgt_err)?;
    let commands: Vec<Value> = latest
        .iter()
        .filter(|cmd| p.node_uuid.is_empty() || cmd.node_uuid == p.node_uuid)
        .map(command_view)
        .collect();
    let pending_views: Vec<Value> = pending.iter().map(command_view).collect();
    Ok(json!({
        "pending_commands": pending_views,
        "commands": commands,
        "cores": [CORE_XRAY, CORE_SING_BOX],
        "xray_version": "v26.6.27",
        "singbox_version": "v1.14.3",
    }))
}

fn handle_settings_get(state: &AppState, meta: &ContextMeta) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let st = &state.nodemgt_store;
    let token = st.get_setting("cf_api_token").unwrap_or_default();
    let email = st.get_setting("acme_email").unwrap_or_default();
    let cfg = state.nodemgt_subhttp.load_config().map_err(nodemgt_err)?;
    let (https_cert, https_key, https_domains) = state.nodemgt_subhttp.panel_certificate();
    let (publish_name, publish_userinfo) = subhttp::metadata_publish_flags(st);
    Ok(json!({
        "cf_api_token_set": !token.trim().is_empty(),
        "acme_email": email,
        "sub_listen_port": cfg.listen_port,
        "sub_public_port": cfg.public_port,
        "sub_path": cfg.path,
        "sub_public_host": cfg.public_host,
        "sub_domain": cfg.domain,
        "sub_reuse_https": cfg.reuse_https,
        "sub_publish_name": publish_name,
        "sub_publish_userinfo": publish_userinfo,
        "https_certificate_path": https_cert,
        "https_private_key_path": https_key,
        "https_domains": https_domains,
    }))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SettingsPatch {
    cf_api_token: String,
    clear_issuer: Option<bool>,
    acme_email: Option<String>,
    sub_listen_port: Option<i32>,
    sub_public_port: Option<i32>,
    sub_path: Option<String>,
    sub_public_host: Option<String>,
    sub_reuse_https: Option<bool>,
    sub_publish_name: Option<bool>,
    sub_publish_userinfo: Option<bool>,
}

struct SettingsSnapshot {
    token: String,
    email: String,
    listen_port: i32,
    public_port: i32,
    path: String,
    public_host: String,
    reuse_https: bool,
    publish_name: bool,
    publish_userinfo: bool,
}

fn snapshot_settings(st: &NodeMgtStore) -> SettingsSnapshot {
    let token = st.get_setting("cf_api_token").unwrap_or_default();
    let email = st.get_setting("acme_email").unwrap_or_default();
    let listen_port = st
        .get_setting("sub_listen_port")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    let public_port = st
        .get_setting("sub_public_port")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    let path_raw = st.get_setting("sub_path").unwrap_or_default();
    let host_raw = st.get_setting("sub_public_host").unwrap_or_default();
    let reuse_raw = st.get_setting("sub_reuse_https").unwrap_or_default();
    let legacy_cert = st.get_setting("sub_cert_path").unwrap_or_default();
    let legacy_key = st.get_setting("sub_key_path").unwrap_or_default();
    let (publish_name, publish_userinfo) = subhttp::metadata_publish_flags(st);
    SettingsSnapshot {
        token,
        email,
        listen_port,
        public_port,
        path: subhttp::normalize_path(&path_raw),
        public_host: host_raw.trim().to_string(),
        reuse_https: subhttp::setting_on(&reuse_raw)
            || (!legacy_cert.trim().is_empty() && !legacy_key.trim().is_empty()),
        publish_name,
        publish_userinfo,
    }
}

fn settings_changed(p: &SettingsPatch, prev: &SettingsSnapshot) -> Vec<&'static str> {
    let mut changed = Vec::new();
    if p.clear_issuer == Some(true) {
        if !prev.token.trim().is_empty() || !prev.email.trim().is_empty() {
            changed.push("clear_issuer");
        }
    } else {
        let tok = p.cf_api_token.trim();
        if !tok.is_empty() && tok != prev.token.trim() {
            changed.push("cf_api_token");
        }
        if let Some(ref email) = p.acme_email {
            if email.trim() != prev.email.trim() {
                changed.push("acme_email");
            }
        }
    }
    if p.sub_listen_port.map(|v| v != prev.listen_port).unwrap_or(false) {
        changed.push("sub_listen_port");
    }
    if p.sub_public_port.map(|v| v != prev.public_port).unwrap_or(false) {
        changed.push("sub_public_port");
    }
    if let Some(ref sp) = p.sub_path {
        if subhttp::normalize_path(sp) != prev.path {
            changed.push("sub_path");
        }
    }
    if let Some(ref sh) = p.sub_public_host {
        if sh.trim() != prev.public_host {
            changed.push("sub_public_host");
        }
    }
    if p.sub_reuse_https.map(|v| v != prev.reuse_https).unwrap_or(false) {
        changed.push("sub_reuse_https");
    }
    if p.sub_publish_name.map(|v| v != prev.publish_name).unwrap_or(false) {
        changed.push("sub_publish_name");
    }
    if p.sub_publish_userinfo
        .map(|v| v != prev.publish_userinfo)
        .unwrap_or(false)
    {
        changed.push("sub_publish_userinfo");
    }
    changed
}

async fn handle_settings_set(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    let p: SettingsPatch = bind_params(req)?;
    if let Some(ref sp) = p.sub_path {
        let cand = subhttp::normalize_path(sp);
        if cand == "/" {
            return Err(JsonRpcError::new(
                INVALID_PARAMS,
                "subscription path required",
                None,
            ));
        }
        if subhttp::is_reserved_path(&cand) {
            return Err(JsonRpcError::new(
                INVALID_PARAMS,
                "subscription path is reserved",
                None,
            ));
        }
    }
    let st = &state.nodemgt_store;
    let prev = snapshot_settings(st);
    if p.clear_issuer == Some(true) {
        st.delete_setting("cf_api_token").map_err(nodemgt_err)?;
        st.delete_setting("acme_email").map_err(nodemgt_err)?;
    } else {
        if !p.cf_api_token.trim().is_empty() {
            st.set_setting("cf_api_token", p.cf_api_token.trim())
                .map_err(nodemgt_err)?;
        }
        if let Some(ref email) = p.acme_email {
            let email = email.trim();
            if email.is_empty() {
                return Err(JsonRpcError::new(
                    INVALID_PARAMS,
                    "acme email required",
                    None,
                ));
            }
            let stored_token = st.get_setting("cf_api_token").unwrap_or_default();
            if stored_token.trim().is_empty() {
                return Err(JsonRpcError::new(
                    INVALID_PARAMS,
                    "cloudflare api token required",
                    None,
                ));
            }
            st.set_setting("acme_email", email).map_err(nodemgt_err)?;
        }
    }
    let restart_sub =
        p.sub_listen_port.is_some() || p.sub_path.is_some() || p.sub_reuse_https.is_some();
    if let Some(port) = p.sub_listen_port {
        if !(0..=65535).contains(&port) {
            return Err(JsonRpcError::new(
                INVALID_PARAMS,
                "invalid subscription port",
                None,
            ));
        }
        st.set_setting("sub_listen_port", &port.to_string())
            .map_err(nodemgt_err)?;
    }
    if let Some(port) = p.sub_public_port {
        if !(0..=65535).contains(&port) {
            return Err(JsonRpcError::new(
                INVALID_PARAMS,
                "invalid reverse proxy port",
                None,
            ));
        }
        st.set_setting("sub_public_port", &port.to_string())
            .map_err(nodemgt_err)?;
    }
    if let Some(ref sp) = p.sub_path {
        let path = subhttp::normalize_path(sp);
        if path == "/" || subhttp::is_reserved_path(&path) {
            return Err(JsonRpcError::new(
                INVALID_PARAMS,
                "subscription path is reserved",
                None,
            ));
        }
        st.set_setting("sub_path", &path).map_err(nodemgt_err)?;
    }
    if let Some(ref host) = p.sub_public_host {
        st.set_setting("sub_public_host", host.trim())
            .map_err(nodemgt_err)?;
    }
    if let Some(reuse) = p.sub_reuse_https {
        st.set_setting("sub_reuse_https", if reuse { "true" } else { "false" })
            .map_err(nodemgt_err)?;
        for key in ["sub_cert_path", "sub_key_path", "sub_domain"] {
            st.set_setting(key, "").map_err(nodemgt_err)?;
        }
    }
    if let Some(v) = p.sub_publish_name {
        st.set_setting(subhttp::SETTING_PUBLISH_NAME, if v { "true" } else { "false" })
            .map_err(nodemgt_err)?;
    }
    if let Some(v) = p.sub_publish_userinfo {
        st.set_setting(
            subhttp::SETTING_PUBLISH_USERINFO,
            if v { "true" } else { "false" },
        )
        .map_err(nodemgt_err)?;
    }
    state.nodemgt_subhttp.invalidate_cache();
    let changed = settings_changed(&p, &prev);
    if p.sub_public_host.is_some() || p.sub_reuse_https.is_some() || restart_sub {
        let cfg = state.nodemgt_subhttp.load_config().map_err(nodemgt_err)?;
        cfg.validate_tls()
            .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
        if restart_sub {
            state
                .nodemgt_subhttp
                .apply(cfg)
                .await
                .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
        }
    }
    if !changed.is_empty() {
        let joined = changed.join(",");
        nodemgt_audit(
            state,
            meta,
            "nodemgt.settings.set",
            "nodemgt",
            &joined,
            &[("settings", &joined)],
        );
    }
    handle_settings_get(state, meta)
}

fn handle_node_list(state: &AppState) -> Result<Value, JsonRpcError> {
    let rows = state
        .nodemgt_store
        .list_node_profiles()
        .map_err(nodemgt_err)?;
    serde_json::to_value(rows).map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e.to_string(), None))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct NodeUpsertParams {
    node_uuid: String,
    dial_stack: String,
}

fn handle_node_upsert(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let p: NodeUpsertParams = bind_params(req)?;
    if p.node_uuid.trim().is_empty() {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "node_uuid required",
            None,
        ));
    }
    match state.clients.get_client_by_uuid(&p.node_uuid) {
        Ok(Some(_)) => {}
        Ok(None) => return Err(nodemgt_err(StoreError::not_found())),
        Err(e) => return Err(JsonRpcError::new(INTERNAL_ERROR, e, None)),
    }
    let row = state
        .nodemgt_store
        .upsert_node_profile(&p.node_uuid, &p.dial_stack)
        .map_err(nodemgt_err)?;
    let display = state.clients.display_name(&p.node_uuid);
    nodemgt_audit(
        state,
        meta,
        "nodemgt.node.upsert",
        &p.node_uuid,
        &display,
        &[("stack", &row.dial_stack)],
    );
    nodemgt_push(state, &p.node_uuid);
    serde_json::to_value(row).map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e.to_string(), None))
}

// ============================================================================
// Subscription Templates (5, 1:1 admin.nodemgt_templates.go)
// ============================================================================

fn handle_template_list(state: &AppState) -> Result<Value, JsonRpcError> {
    let st = &state.nodemgt_store;
    let rows = st.list_subscription_templates().map_err(nodemgt_err)?;
    let bindings = st
        .list_subscription_template_bindings()
        .map_err(nodemgt_err)?;
    Ok(json!({
        "templates": rows,
        "builtins": subhttp::builtin_templates(),
        "bindings": bindings,
    }))
}

async fn handle_template_upsert(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let mut row: SubscriptionTemplate = bind_params(req)?;
    let prepared = state
        .helper
        .subtpl_prepare(&row.kind, &row.content)
        .await
        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
    row.content = prepared;
    state
        .nodemgt_store
        .upsert_subscription_template(&mut row)
        .map_err(nodemgt_err)?;
    nodemgt_audit(
        state,
        meta,
        "nodemgt.template.upsert",
        &row.id,
        &row.name,
        &[],
    );
    serde_json::to_value(row).map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e.to_string(), None))
}

fn handle_template_delete(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let p: IdParam = bind_params(req)?;
    let st = &state.nodemgt_store;
    let name = st
        .get_subscription_template(&p.id)
        .ok()
        .filter(|r| !r.name.trim().is_empty())
        .map(|r| r.name)
        .unwrap_or_else(|| p.id.clone());
    st.delete_subscription_template(&p.id).map_err(nodemgt_err)?;
    nodemgt_audit(state, meta, "nodemgt.template.delete", &p.id, &name, &[]);
    Ok(json!({"ok": true}))
}

fn handle_template_bind(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let mut row: SubscriptionTemplateBinding = bind_params(req)?;
    let client = subhttp::normalize_client(&row.client)
        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
    row.client = client;
    state
        .nodemgt_store
        .set_subscription_template_binding(&mut row)
        .map_err(nodemgt_err)?;
    let detail = format!("{}/{}", row.scope, row.client);
    nodemgt_audit(
        state,
        meta,
        "nodemgt.template.bind",
        &row.scope_id,
        &detail,
        &[],
    );
    Ok(json!({"ok": true}))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct TemplatePreviewParams {
    subscription_id: String,
    target: String,
    template: SubscriptionTemplate,
}

async fn handle_template_preview(
    state: &AppState,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let p: TemplatePreviewParams = bind_params(req)?;
    let row = state
        .nodemgt_store
        .get_subscription(&p.subscription_id)
        .map_err(|_| nodemgt_err(StoreError::not_found()))?;
    let doc = state
        .nodemgt_subhttp
        .generate(
            &row,
            GenerateRequest {
                target: p.target,
                format: String::new(),
                user_agent: String::new(),
                template: Some(p.template),
            },
        )
        .await
        .map_err(nodemgt_err)?;
    serde_json::to_value(doc).map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e.to_string(), None))
}
