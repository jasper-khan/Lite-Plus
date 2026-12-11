use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::database::auditlog;
use crate::database::firewall as fwstore;
use crate::database::models::{Client, ClientFirewallIntent};
use crate::database::protection as protstore;
use crate::protocol::v2;
use crate::rpc::{
    ContextMeta, JsonRpcError, JsonRpcRequest, INTERNAL_ERROR, INVALID_PARAMS, NOT_FOUND,
    PERMISSION_DENIED, ROLE_ADMIN,
};
use crate::web::firewall;
use crate::web::jsonrpc::deny_api_key;
use crate::web::protection;
use crate::web::remote::{agent_remote_allowed, remote_management_enabled};
use crate::web::rpc_s4::{attach_rotated_grant, require_scheduled_exec_actor};
use crate::web::state::AppState;

pub fn register_s5_methods(state: &Arc<AppState>) {
    let rpc = &state.rpc;

    // Firewall (5)
    reg_async(rpc, state, "getFirewall", "Get per-node firewall intent", |st, m, req| {
        Box::pin(async move { handle_get_firewall(&st, &m, &req) })
    });
    reg_async(rpc, state, "saveFirewall", "Save and apply per-node firewall intent", |st, m, req| {
        Box::pin(async move { handle_save_firewall(&st, &m, &req).await })
    });
    reg_async(rpc, state, "snapshotFirewall", "Scan host firewall rules", |st, m, req| {
        Box::pin(async move { handle_snapshot_firewall(&st, &m, &req).await })
    });
    reg_async(rpc, state, "adoptFirewall", "Adopt host firewall rules into Plus", |st, m, req| {
        Box::pin(async move { handle_adopt_firewall(&st, &m, &req).await })
    });
    reg_async(rpc, state, "installFirewall", "Install nftables on a node with no host firewall", |st, m, req| {
        Box::pin(async move { handle_install_firewall(&st, &m, &req).await })
    });

    // Service Protection (9)
    reg_async(rpc, state, "getProtection", "Get per-node service protection state", |st, m, req| {
        Box::pin(async move { handle_get_protection(&st, &m, &req) })
    });
    reg_async(rpc, state, "precheckProtection", "Precheck nftables protection upgrade", |st, m, req| {
        Box::pin(async move { handle_precheck_protection(&st, &m, &req).await })
    });
    reg_async(rpc, state, "upgradeProtection", "Install or enable nftables protection runtime", |st, m, req| {
        Box::pin(async move { handle_upgrade_protection(&st, &m, &req).await })
    });
    reg_async(rpc, state, "saveProtection", "Save service protection config", |st, m, req| {
        Box::pin(async move { handle_save_protection(&st, &m, &req) })
    });
    reg_async(rpc, state, "previewProtection", "Preview parsed access log fields", |st, m, req| {
        Box::pin(async move { handle_preview_protection(&st, &m, &req).await })
    });
    reg_async(rpc, state, "unbanProtection", "Unban an IP locally or in a group", |st, m, req| {
        Box::pin(async move { handle_unban_protection(&st, &m, &req) })
    });
    reg_async(rpc, state, "listProtectionGroups", "List protection groups", |st, m, _req| {
        Box::pin(async move { handle_list_protection_groups(&st, &m) })
    });
    reg_async(rpc, state, "saveProtectionGroup", "Create or update a protection group", |st, m, req| {
        Box::pin(async move { handle_save_protection_group(&st, &m, &req) })
    });
    reg_async(rpc, state, "deleteProtectionGroup", "Delete a protection group", |st, m, req| {
        Box::pin(async move { handle_delete_protection_group(&st, &m, &req) })
    });
}

fn reg_async<F>(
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

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    let opt = Option::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

fn bind_rpc_params<T: serde::de::DeserializeOwned + Default>(
    req: &JsonRpcRequest,
) -> Result<T, JsonRpcError> {
    match &req.params {
        None | Some(Value::Null) => Ok(T::default()),
        Some(v) => serde_json::from_value(v.clone())
            .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e.to_string(), None)),
    }
}

fn load_firewall_client(state: &AppState, uuid: &str) -> Result<Client, JsonRpcError> {
    let uuid = uuid.trim();
    if uuid.is_empty() {
        return Err(JsonRpcError::new(INVALID_PARAMS, "uuid required", None));
    }
    state
        .clients
        .get_client_by_uuid(uuid)
        .map_err(|_| JsonRpcError::new(NOT_FOUND, "client not found", None))?
        .ok_or_else(|| JsonRpcError::new(NOT_FOUND, "client not found", None))
}

fn consume_grant(
    state: &AppState,
    user_uuid: &str,
    meta: &ContextMeta,
    grant: &str,
    page_id: &str,
) -> Result<(DateTime<Utc>, u64), JsonRpcError> {
    state
        .remotectl
        .take_exec_grant(grant, user_uuid, &meta.session_token, page_id)
        .map_err(|e| JsonRpcError::new(PERMISSION_DENIED, e.to_string(), None))
}

// ============================================================================
// Firewall RPC handlers (1:1 with web/rpc/jsonrpc/admin.firewall.go)
// ============================================================================

#[derive(Deserialize, Default)]
#[serde(default)]
struct UuidParam {
    uuid: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct FirewallSaveBody {
    uuid: String,
    #[serde(rename = "block_ping_v4")]
    block_ping4: bool,
    #[serde(rename = "block_ping_v6")]
    block_ping6: bool,
    #[serde(rename = "default_deny_v4")]
    default_deny4: bool,
    #[serde(rename = "default_deny_v6")]
    default_deny6: bool,
    ssh_port: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    omit_keep: Vec<String>,
    #[serde(deserialize_with = "deserialize_null_default")]
    rules: Vec<v2::FirewallRule>,
    grant: String,
    page_id: String,
}

fn handle_get_firewall(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    if !remote_management_enabled(&state.config) {
        return Err(JsonRpcError::new(
            PERMISSION_DENIED,
            firewall::ERR_SITE_REMOTE_OFF,
            None,
        ));
    }
    let params: UuidParam = bind_rpc_params(req)?;
    let client = load_firewall_client(state, &params.uuid)?;
    let row = fwstore::ensure_row(&state.db, &client.uuid)
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    let row = reconcile_orphan_inbound(state, &client.uuid, row);
    let snap = fwstore::snapshot_from_row(Some(&row));
    Ok(Value::Object(firewall_view(
        state,
        &client,
        Some(&row),
        snap.as_ref(),
        false,
    )))
}

async fn handle_snapshot_firewall(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    if !remote_management_enabled(&state.config) {
        return Err(JsonRpcError::new(
            PERMISSION_DENIED,
            firewall::ERR_SITE_REMOTE_OFF,
            None,
        ));
    }
    let params: UuidParam = bind_rpc_params(req)?;
    let client = load_firewall_client(state, &params.uuid)?;
    let row = fwstore::ensure_row(&state.db, &client.uuid)
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    if !firewall::unavailable_reason(&client).is_empty() {
        let snap = fwstore::snapshot_from_row(Some(&row));
        return Ok(Value::Object(firewall_view(
            state,
            &client,
            Some(&row),
            snap.as_ref(),
            false,
        )));
    }
    let (result, got) = state
        .firewall
        .dispatch_snapshot(&client.uuid)
        .await
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    if got {
        let _ = state
            .firewall
            .save_clean_snapshot(&client.uuid, result.clone());
        let latest = fwstore::get(&state.db, &client.uuid).ok().flatten();
        return Ok(Value::Object(firewall_view(
            state,
            &client,
            latest.as_ref(),
            Some(&result),
            true,
        )));
    }
    let snap = fwstore::snapshot_from_row(Some(&row));
    Ok(Value::Object(firewall_view(
        state,
        &client,
        Some(&row),
        snap.as_ref(),
        false,
    )))
}

async fn handle_save_firewall(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let user_uuid = require_scheduled_exec_actor(state, meta)?;
    let params: FirewallSaveBody = bind_rpc_params(req)?;
    let client = load_firewall_client(state, &params.uuid)?;
    agent_remote_allowed(&client).map_err(|e| JsonRpcError::new(PERMISSION_DENIED, e, None))?;
    state
        .firewall
        .ensure_apply_allowed(&client.uuid)
        .map_err(|e| JsonRpcError::new(PERMISSION_DENIED, e, None))?;

    let mut intent = firewall::normalize_intent(v2::FirewallIntent {
        revision: 0,
        block_ping4: params.block_ping4,
        block_ping6: params.block_ping6,
        default_deny4: params.default_deny4,
        default_deny6: params.default_deny6,
        ssh_port: params.ssh_port,
        omit_keep: params.omit_keep,
        rules: params.rules,
    })
    .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;

    if let Some(live) = fwstore::live_inbound_ids(&state.db, &client.uuid) {
        intent.rules = firewall::drop_orphan_inbound_rules(intent.rules, Some(&live));
    }
    let row = fwstore::get(&state.db, &client.uuid)
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    let prev_ssh = row
        .as_ref()
        .map(|r| r.ssh_port.trim().to_string())
        .unwrap_or_default();
    let prev_intent = fwstore::intent_from_row(row.as_ref());
    state
        .firewall
        .guard_default_deny(&client.uuid, &prev_intent, &intent)
        .await
        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;

    let (expires, grant_epoch) =
        consume_grant(state, &user_uuid, meta, &params.grant, &params.page_id)?;
    let saved = fwstore::save_intent(&state.db, &client.uuid, intent.clone())
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "info",
        "audit.firewall_save",
        &[("name", &client.name)],
    );
    let applied = fwstore::intent_from_row(Some(&saved));
    let holes = firewall::listen_holes(&client.uuid, &applied);
    let (result, got) = state.firewall.dispatch_apply(&client.uuid, applied, holes).await;
    if got && result.status != v2::FIREWALL_STATUS_OK && intent.ssh_port.trim() != prev_ssh {
        let _ = fwstore::revert_ssh_port(&state.db, &client.uuid, &prev_ssh);
    }
    if got {
        let _ = state
            .firewall
            .save_clean_snapshot(&client.uuid, result.clone());
    }
    let latest = fwstore::get(&state.db, &client.uuid).ok().flatten();
    let stored_snap = fwstore::snapshot_from_row(latest.as_ref());
    let snap = if got { Some(&result) } else { stored_snap.as_ref() };
    let view = firewall_view(state, &client, latest.as_ref(), snap, got);
    Ok(attach_rotated_grant(
        state,
        &user_uuid,
        &meta.session_token,
        &params.page_id,
        expires,
        grant_epoch,
        view,
    ))
}

async fn handle_adopt_firewall(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let user_uuid = require_scheduled_exec_actor(state, meta)?;
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Params {
        uuid: String,
        #[serde(deserialize_with = "deserialize_null_default")]
        keys: Vec<String>,
        disable_original: bool,
        grant: String,
        page_id: String,
    }
    let params: Params = bind_rpc_params(req)?;
    let client = load_firewall_client(state, &params.uuid)?;
    agent_remote_allowed(&client).map_err(|e| JsonRpcError::new(PERMISSION_DENIED, e, None))?;
    state
        .firewall
        .ensure_apply_allowed(&client.uuid)
        .map_err(|e| JsonRpcError::new(PERMISSION_DENIED, e, None))?;

    let row = fwstore::ensure_row(&state.db, &client.uuid)
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    let Some(mut snap) = fwstore::snapshot_from_row(Some(&row)) else {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "host rules are not loaded",
            None,
        ));
    };
    snap.host_rules = firewall::drop_owned_host_noise(snap.host_rules);
    let mut intent = fwstore::intent_from_row(Some(&row));
    let wanted: HashSet<String> = params
        .keys
        .iter()
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty())
        .collect();

    let mut priority = 100i32;
    for rule in &intent.rules {
        if rule.priority >= priority {
            priority = rule.priority + 1;
        }
    }
    let mut adopted = 0usize;
    for host in &snap.host_rules {
        if !host.adoptable || !wanted.contains(&host.key) {
            continue;
        }
        let Ok(rule) = firewall::normalize_rule(v2::FirewallRule {
            id: String::new(),
            enabled: true,
            action: host.action.clone(),
            protocol: host.protocol.clone(),
            port: host.port.clone(),
            source: host.source.clone(),
            stack: host.stack.clone(),
            comment: host.comment.clone(),
            origin: v2::FIREWALL_ORIGIN_IMPORTED.to_string(),
            priority,
            inbound_id: String::new(),
            host_key: host.key.clone(),
        }) else {
            continue;
        };
        intent.rules.push(rule);
        priority += 1;
        adopted += 1;
    }
    if adopted == 0 {
        return Err(JsonRpcError::new(
            INVALID_PARAMS,
            "no adoptable rules selected",
            None,
        ));
    }
    intent = firewall::normalize_intent(intent)
        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;

    let (expires, grant_epoch) =
        consume_grant(state, &user_uuid, meta, &params.grant, &params.page_id)?;
    let saved = fwstore::save_intent(&state.db, &client.uuid, intent)
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "info",
        "audit.firewall_adopt",
        &[("name", &client.name)],
    );
    let applied = fwstore::intent_from_row(Some(&saved));
    let holes = firewall::listen_holes(&client.uuid, &applied);
    let (mut result, mut got) = state.firewall.dispatch_apply(&client.uuid, applied, holes).await;
    let applied_ok = got && result.status == v2::FIREWALL_STATUS_OK;
    let mut disable_original = "";
    let mut disable_original_error = String::new();
    if params.disable_original && applied_ok && !params.keys.is_empty() {
        let (adopt_result, adopt_got) = state
            .firewall
            .dispatch_adopt(&client.uuid, params.keys)
            .await;
        if !adopt_got {
            disable_original = "timeout";
        } else if !adopt_result.status.is_empty() && adopt_result.status != v2::FIREWALL_STATUS_OK {
            disable_original = "failed";
            disable_original_error = adopt_result.error.trim().to_string();
            result = adopt_result;
            got = true;
        } else {
            result = adopt_result;
            got = true;
        }
    }
    if got {
        let _ = state
            .firewall
            .save_clean_snapshot(&client.uuid, result.clone());
    }
    let latest = fwstore::get(&state.db, &client.uuid).ok().flatten();
    let stored_snap = fwstore::snapshot_from_row(latest.as_ref());
    let out_snap = if got {
        Some(&result)
    } else {
        stored_snap.as_ref()
    };
    let mut view = firewall_view(state, &client, latest.as_ref(), out_snap, got);
    if !disable_original.is_empty() {
        view.insert(
            "disable_original".to_string(),
            Value::String(disable_original.to_string()),
        );
        if !disable_original_error.is_empty() {
            view.insert(
                "disable_original_error".to_string(),
                Value::String(disable_original_error),
            );
        }
    }
    Ok(attach_rotated_grant(
        state,
        &user_uuid,
        &meta.session_token,
        &params.page_id,
        expires,
        grant_epoch,
        view,
    ))
}

async fn handle_install_firewall(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let user_uuid = require_scheduled_exec_actor(state, meta)?;
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Params {
        uuid: String,
        grant: String,
        page_id: String,
    }
    let params: Params = bind_rpc_params(req)?;
    let client = load_firewall_client(state, &params.uuid)?;
    agent_remote_allowed(&client).map_err(|e| JsonRpcError::new(PERMISSION_DENIED, e, None))?;
    state
        .firewall
        .ensure_apply_allowed(&client.uuid)
        .map_err(|e| JsonRpcError::new(PERMISSION_DENIED, e, None))?;

    let (expires, grant_epoch) =
        consume_grant(state, &user_uuid, meta, &params.grant, &params.page_id)?;
    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "info",
        "audit.firewall_install",
        &[("name", &client.name)],
    );
    let (result, got) = state
        .firewall
        .dispatch_install(&client.uuid)
        .await
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    if got {
        let _ = state
            .firewall
            .save_clean_snapshot(&client.uuid, result.clone());
    }
    let row = fwstore::get(&state.db, &client.uuid).ok().flatten();
    let stored_snap = fwstore::snapshot_from_row(row.as_ref());
    let snap = if got {
        Some(&result)
    } else {
        stored_snap.as_ref()
    };
    let mut view = firewall_view(state, &client, row.as_ref(), snap, got);
    if got && !result.status.is_empty() && result.status != v2::FIREWALL_STATUS_OK {
        view.insert(
            "delivery_status".to_string(),
            Value::String("failed".to_string()),
        );
        view.insert(
            "delivery_error".to_string(),
            Value::String(result.error.trim().to_string()),
        );
    }
    if !got {
        view.insert(
            "delivery_status".to_string(),
            Value::String("queued".to_string()),
        );
    }
    Ok(attach_rotated_grant(
        state,
        &user_uuid,
        &meta.session_token,
        &params.page_id,
        expires,
        grant_epoch,
        view,
    ))
}

fn reconcile_orphan_inbound(
    state: &AppState,
    node_uuid: &str,
    row: ClientFirewallIntent,
) -> ClientFirewallIntent {
    let Some(live) = fwstore::live_inbound_ids(&state.db, node_uuid) else {
        return row;
    };
    let mut intent = fwstore::intent_from_row(Some(&row));
    let before = intent.rules.len();
    let cleaned = firewall::drop_orphan_inbound_rules(intent.rules, Some(&live));
    if cleaned.len() == before {
        return row;
    }
    intent.rules = cleaned;
    fwstore::save_intent(&state.db, node_uuid, intent).unwrap_or(row)
}

fn firewall_view(
    state: &AppState,
    client: &Client,
    row: Option<&ClientFirewallIntent>,
    snap: Option<&v2::FirewallResultParams>,
    live: bool,
) -> Map<String, Value> {
    let blocked = snap.map_or(false, |s| {
        s.default_deny_blocked || firewall::default_deny_conflict(&s.backend, &s.outer_managers)
    });
    let mut intent = firewall::apply_default_deny_view(fwstore::intent_from_row(row), blocked);
    let mut keep = snap.map(|s| s.keep_rules.clone()).unwrap_or_default();
    let (stack_v4, stack_v6) = firewall::reported_stacks(&client.ipv4, &client.ipv6);

    let (status, err_text, applied, snapshot_at, applied_live) = match row {
        Some(r) => (
            r.delivery_status.clone(),
            r.delivery_error.clone(),
            r.applied_revision,
            r.snapshot_at,
            r.delivery_status == fwstore::DELIVERY_APPLIED && r.applied_revision >= r.revision,
        ),
        None => (String::new(), String::new(), 0u64, None, false),
    };
    let snap_port = snap.map(|s| s.ssh_port.as_str()).unwrap_or("");
    let ssh_port = firewall::display_ssh_port(&intent.ssh_port, snap_port, applied_live);
    keep = firewall::rewrite_keep_ssh(keep, &ssh_port, stack_v4, stack_v6);
    keep = firewall::drop_omitted_keep(keep, &intent.omit_keep);
    intent = firewall::attach_keep_rules(intent, keep.clone());

    let online = state.agent_hub.is_present(&client.uuid);
    let mut out = Map::new();
    out.insert("uuid".to_string(), Value::String(client.uuid.clone()));
    out.insert("name".to_string(), Value::String(client.name.clone()));
    out.insert(
        "intent".to_string(),
        serde_json::to_value(intent).unwrap_or(Value::Null),
    );
    out.insert("delivery_status".to_string(), Value::String(status));
    out.insert("delivery_error".to_string(), Value::String(err_text));
    out.insert("applied_revision".to_string(), json!(applied));
    out.insert("live".to_string(), Value::Bool(live));
    out.insert(
        "supported".to_string(),
        Value::Bool(firewall::node_supports(client)),
    );
    out.insert(
        "unavailable".to_string(),
        Value::String(firewall::unavailable_reason(client).to_string()),
    );
    out.insert("online".to_string(), Value::Bool(online));
    if let Some(at) = snapshot_at {
        out.insert(
            "snapshot_at".to_string(),
            serde_json::to_value(at).unwrap_or(Value::Null),
        );
    }
    if let Some(s) = snap {
        let mut cloned = s.clone();
        cloned.keep_rules = keep;
        cloned.host_rules = firewall::drop_owned_host_noise(cloned.host_rules);
        cloned.has_stacks = true;
        cloned.stack_v4 = stack_v4;
        cloned.stack_v6 = stack_v6;
        if !ssh_port.is_empty() {
            cloned.ssh_port = ssh_port;
        }
        out.insert(
            "snapshot".to_string(),
            serde_json::to_value(cloned).unwrap_or(Value::Null),
        );
    }
    out
}

// ============================================================================
// Service Protection RPC handlers (1:1 with web/rpc/jsonrpc/admin.protection.go)
// ============================================================================

fn handle_get_protection(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    if !remote_management_enabled(&state.config) {
        return Err(JsonRpcError::new(
            PERMISSION_DENIED,
            firewall::ERR_SITE_REMOTE_OFF,
            None,
        ));
    }
    let params: UuidParam = bind_rpc_params(req)?;
    let client = load_firewall_client(state, &params.uuid)?;
    let view = state
        .protection
        .view(&client)
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    Ok(Value::Object(view))
}

async fn handle_precheck_protection(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    if !remote_management_enabled(&state.config) {
        return Err(JsonRpcError::new(
            PERMISSION_DENIED,
            firewall::ERR_SITE_REMOTE_OFF,
            None,
        ));
    }
    let params: UuidParam = bind_rpc_params(req)?;
    let client = load_firewall_client(state, &params.uuid)?;
    if !protection::unavailable_reason(&client).is_empty() {
        let view = state
            .protection
            .view(&client)
            .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
        return Ok(Value::Object(view));
    }
    let (result, got) = state
        .protection
        .dispatch_precheck(&client.uuid)
        .await
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    if got {
        if let Some(ref cap) = result.capability {
            let _ = protstore::save_capability(&state.db, &client.uuid, cap);
        }
    }
    let mut view = state
        .protection
        .view(&client)
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    if got {
        view.insert(
            "precheck".to_string(),
            serde_json::to_value(result).unwrap_or(Value::Null),
        );
    }
    Ok(Value::Object(view))
}

async fn handle_upgrade_protection(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let user_uuid = require_scheduled_exec_actor(state, meta)?;
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Params {
        uuid: String,
        grant: String,
        page_id: String,
    }
    let params: Params = bind_rpc_params(req)?;
    let client = load_firewall_client(state, &params.uuid)?;
    agent_remote_allowed(&client).map_err(|e| JsonRpcError::new(PERMISSION_DENIED, e, None))?;
    state
        .protection
        .ensure_apply_allowed(&client.uuid)
        .map_err(|e| JsonRpcError::new(PERMISSION_DENIED, e, None))?;

    let (expires, grant_epoch) =
        consume_grant(state, &user_uuid, meta, &params.grant, &params.page_id)?;
    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "info",
        "audit.protection_upgrade",
        &[("name", &client.name)],
    );
    let _ = state
        .protection
        .start_upgrade(&client.uuid)
        .await
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    let view = state
        .protection
        .view(&client)
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    Ok(attach_rotated_grant(
        state,
        &user_uuid,
        &meta.session_token,
        &params.page_id,
        expires,
        grant_epoch,
        view,
    ))
}

fn handle_save_protection(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let user_uuid = require_scheduled_exec_actor(state, meta)?;
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Params {
        uuid: String,
        grant: String,
        page_id: String,
        config: v2::ProtectionConfig,
    }
    let params: Params = bind_rpc_params(req)?;
    let client = load_firewall_client(state, &params.uuid)?;
    agent_remote_allowed(&client).map_err(|e| JsonRpcError::new(PERMISSION_DENIED, e, None))?;
    state
        .protection
        .ensure_apply_allowed(&client.uuid)
        .map_err(|e| JsonRpcError::new(PERMISSION_DENIED, e, None))?;

    protection::normalize_config(params.config.clone())
        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;

    let (expires, grant_epoch) =
        consume_grant(state, &user_uuid, meta, &params.grant, &params.page_id)?;
    state
        .protection
        .save_config(&client.uuid, params.config)
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "info",
        "audit.protection_save",
        &[("name", &client.name)],
    );
    let view = state
        .protection
        .view(&client)
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    Ok(attach_rotated_grant(
        state,
        &user_uuid,
        &meta.session_token,
        &params.page_id,
        expires,
        grant_epoch,
        view,
    ))
}

async fn handle_preview_protection(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let user_uuid = require_scheduled_exec_actor(state, meta)?;
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Params {
        uuid: String,
        grant: String,
        page_id: String,
        source_id: String,
        path: String,
        format: String,
    }
    let params: Params = bind_rpc_params(req)?;
    let client = load_firewall_client(state, &params.uuid)?;
    agent_remote_allowed(&client).map_err(|e| JsonRpcError::new(PERMISSION_DENIED, e, None))?;
    state
        .protection
        .ensure_apply_allowed(&client.uuid)
        .map_err(|e| JsonRpcError::new(PERMISSION_DENIED, e, None))?;

    let (expires, grant_epoch) =
        consume_grant(state, &user_uuid, meta, &params.grant, &params.page_id)?;
    let (result, got) = state
        .protection
        .dispatch_preview(
            &client.uuid,
            v2::ProtectionPreviewParams {
                request_id: String::new(),
                source_id: params.source_id,
                path: params.path,
                format: params.format,
                limit: 0,
            },
        )
        .await
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    let mut view = state
        .protection
        .view(&client)
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    if got {
        view.insert(
            "preview".to_string(),
            serde_json::to_value(result.preview).unwrap_or(Value::Null),
        );
        if !result.error.is_empty() {
            view.insert(
                "preview_error".to_string(),
                Value::String(result.error),
            );
        }
    }
    Ok(attach_rotated_grant(
        state,
        &user_uuid,
        &meta.session_token,
        &params.page_id,
        expires,
        grant_epoch,
        view,
    ))
}

fn handle_unban_protection(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let user_uuid = require_scheduled_exec_actor(state, meta)?;
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Params {
        uuid: String,
        grant: String,
        page_id: String,
        ip: String,
        group_id: String,
        local: bool,
    }
    let params: Params = bind_rpc_params(req)?;
    let client = load_firewall_client(state, &params.uuid)?;
    agent_remote_allowed(&client).map_err(|e| JsonRpcError::new(PERMISSION_DENIED, e, None))?;
    state
        .protection
        .ensure_apply_allowed(&client.uuid)
        .map_err(|e| JsonRpcError::new(PERMISSION_DENIED, e, None))?;

    let (expires, grant_epoch) =
        consume_grant(state, &user_uuid, meta, &params.grant, &params.page_id)?;
    state
        .protection
        .unban(&client.uuid, &params.ip, &params.group_id, params.local)
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "info",
        "audit.protection_unban",
        &[("name", &client.name)],
    );
    let view = state
        .protection
        .view(&client)
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    Ok(attach_rotated_grant(
        state,
        &user_uuid,
        &meta.session_token,
        &params.page_id,
        expires,
        grant_epoch,
        view,
    ))
}

fn handle_list_protection_groups(
    state: &AppState,
    meta: &ContextMeta,
) -> Result<Value, JsonRpcError> {
    deny_api_key(meta)?;
    if !remote_management_enabled(&state.config) {
        return Err(JsonRpcError::new(
            PERMISSION_DENIED,
            firewall::ERR_SITE_REMOTE_OFF,
            None,
        ));
    }
    let groups = protstore::list_groups(&state.db)
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    Ok(json!({ "groups": groups }))
}

fn handle_save_protection_group(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let user_uuid = require_scheduled_exec_actor(state, meta)?;
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Params {
        uuid: String,
        id: String,
        name: String,
        enabled: Option<bool>,
        #[serde(deserialize_with = "deserialize_null_default")]
        members: Vec<String>,
        grant: String,
        page_id: String,
    }
    let params: Params = bind_rpc_params(req)?;
    let (expires, grant_epoch) =
        consume_grant(state, &user_uuid, meta, &params.grant, &params.page_id)?;
    let res = if params.id.trim().is_empty() {
        state
            .protection
            .create_group(&params.name, &params.members)
            .map(|_| ())
    } else {
        let enabled = params.enabled.unwrap_or(true);
        state
            .protection
            .update_group(&params.id, &params.name, enabled, &params.members)
            .map(|_| ())
    };
    if let Err(err) = res {
        return Err(JsonRpcError::new(INVALID_PARAMS, err, None));
    }
    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "info",
        "audit.protection_group",
        &[("name", &params.name)],
    );
    protection_granted_view(
        state,
        &user_uuid,
        meta,
        &params.uuid,
        &params.page_id,
        expires,
        grant_epoch,
    )
}

fn handle_delete_protection_group(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let user_uuid = require_scheduled_exec_actor(state, meta)?;
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Params {
        uuid: String,
        id: String,
        grant: String,
        page_id: String,
    }
    let params: Params = bind_rpc_params(req)?;
    let (expires, grant_epoch) =
        consume_grant(state, &user_uuid, meta, &params.grant, &params.page_id)?;
    let Some(group) = protstore::get_group(&state.db, &params.id)
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?
    else {
        return Err(JsonRpcError::new(NOT_FOUND, "联动组不存在", None));
    };
    state
        .protection
        .update_group(&params.id, &group.name, false, &[])
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    protstore::delete_group(&state.db, &params.id)
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "info",
        "audit.protection_group_delete",
        &[("name", &group.name)],
    );
    protection_granted_view(
        state,
        &user_uuid,
        meta,
        &params.uuid,
        &params.page_id,
        expires,
        grant_epoch,
    )
}

fn protection_granted_view(
    state: &AppState,
    user_uuid: &str,
    meta: &ContextMeta,
    uuid: &str,
    page_id: &str,
    expires: DateTime<Utc>,
    epoch: u64,
) -> Result<Value, JsonRpcError> {
    if uuid.trim().is_empty() {
        let groups = protstore::list_groups(&state.db).unwrap_or_default();
        let mut map = Map::new();
        map.insert(
            "groups".to_string(),
            serde_json::to_value(groups).unwrap_or(Value::Array(Vec::new())),
        );
        return Ok(attach_rotated_grant(
            state,
            user_uuid,
            &meta.session_token,
            page_id,
            expires,
            epoch,
            map,
        ));
    }
    let client = load_firewall_client(state, uuid)?;
    let view = state
        .protection
        .view(&client)
        .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
    Ok(attach_rotated_grant(
        state,
        user_uuid,
        &meta.session_token,
        page_id,
        expires,
        epoch,
        view,
    ))
}
