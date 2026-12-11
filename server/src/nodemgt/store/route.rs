use std::collections::HashSet;

use rusqlite::{params, Connection};
use serde_json::{json, Map, Value};

use crate::nodemgt::models::{is_zero_time, Inbound, Outbound, Route, CORE_SING_BOX, CORE_XRAY};
use crate::nodemgt::store::chain::{
    inbound_bound_to_chain_conn, managed_route_for_source_conn, outbound_config_equal,
    settings_flag, settings_string, settings_string_list, short_id, CHAIN_STRATEGY_FAILOVER,
    CHAIN_STRATEGY_NONE,
};
use crate::nodemgt::store::{
    get_inbound_conn, get_outbound_conn, get_route_conn, get_user_conn, list_inbounds_conn,
    list_routes_conn, new_id, route_rule_inbound_id, route_rule_outbound_id, upsert_outbound_conn,
    upsert_route_conn, StoreError, StoreResult,
};

// ---------------------------------------------------------------------------
// Per-user routing (1:1 nodemgt/store/route_users.go)
// ---------------------------------------------------------------------------

pub fn core_supports_user_route(core: &str, protocol: &str) -> bool {
    let proto = protocol.trim().to_ascii_lowercase();
    match core.trim().to_ascii_lowercase().as_str() {
        CORE_XRAY | "" => matches!(
            proto.as_str(),
            "vless" | "vmess" | "trojan" | "shadowsocks" | "http" | "socks" | ""
        ),
        CORE_SING_BOX => matches!(
            proto.as_str(),
            "vless"
                | "vmess"
                | "trojan"
                | "shadowsocks"
                | "http"
                | "socks"
                | "mixed"
                | "hysteria2"
                | "tuic"
                | "anytls"
                | ""
        ),
        _ => false,
    }
}

pub fn normalize_route_user_ids(ids: &[String]) -> StoreResult<Vec<String>> {
    let mut out = Vec::with_capacity(ids.len());
    let mut seen = HashSet::new();
    for raw in ids {
        let id = raw.trim();
        if id.is_empty() {
            return Err(StoreError::invalid("empty user id"));
        }
        if seen.insert(id.to_string()) {
            out.push(id.to_string());
        }
    }
    Ok(out)
}

pub fn parse_route_user_ids_value(val: Option<&Value>) -> StoreResult<Vec<String>> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    if v.is_null() {
        return Ok(Vec::new());
    }
    let arr = v
        .as_array()
        .ok_or_else(|| StoreError::invalid("user_ids"))?;
    let mut ids = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| StoreError::invalid("user_ids"))?;
        ids.push(s.to_string());
    }
    normalize_route_user_ids(&ids)
}

pub(crate) fn route_rule_user_ids_strict(rule_json: &str) -> StoreResult<Vec<String>> {
    if rule_json.trim().is_empty() {
        return Ok(Vec::new());
    }
    let val: Value =
        serde_json::from_str(rule_json).map_err(|_| StoreError::invalid("rule_json"))?;
    parse_route_user_ids_value(val.get("user_ids"))
}

pub(crate) fn route_rule_user_ids(rule_json: &str) -> Vec<String> {
    route_rule_user_ids_strict(rule_json).unwrap_or_default()
}

pub(crate) fn route_has_user_constraint(rule_json: &str) -> bool {
    !route_rule_user_ids(rule_json).is_empty()
}

pub(crate) fn normalize_and_validate_route_users_conn(
    conn: &Connection,
    row: &mut Route,
) -> StoreResult<()> {
    let ids = route_rule_user_ids_strict(&row.rule_json)?;
    if ids.is_empty() {
        return Ok(());
    }
    let mut rule = route_rule_map(&row.rule_json);
    rule.insert("user_ids".into(), json!(ids));
    row.rule_json = marshal_route_rule(&rule);
    validate_route_users_with_inbound_conn(conn, row, &ids, None)?;
    validate_user_route_exit_conn(conn, row, None)?;
    validate_chain_user_override_priority_conn(conn, row)
}

fn core_outbound_compatible(inbound_core: &str, _outbound_core: &str, protocol: &str) -> bool {
    let mut in_core = inbound_core.trim().to_ascii_lowercase();
    if in_core.is_empty() {
        in_core = CORE_XRAY.to_string();
    }
    if matches!(
        protocol.trim().to_ascii_lowercase().as_str(),
        "hysteria2" | "tuic" | "anytls"
    ) {
        return in_core == CORE_SING_BOX;
    }
    true
}

fn route_outbound_ok_for_user_conn(
    conn: &Connection,
    node_uuid: &str,
    id: &str,
    inb: Option<&Inbound>,
) -> StoreResult<()> {
    if let Err(e) = route_outbound_ok_conn(conn, node_uuid, id) {
        if e.is_not_found() {
            return Err(StoreError::invalid("outbound required"));
        }
        return Err(e);
    }
    if id == "direct" || id == "block" {
        return Ok(());
    }
    let row = get_outbound_conn(conn, id)?;
    if !row.enabled {
        return Err(StoreError::invalid("outbound disabled"));
    }
    if let Some(inb) = inb {
        if !core_outbound_compatible(&inb.core, &row.core, &row.protocol) {
            return Err(StoreError::invalid("outbound core mismatch"));
        }
    }
    Ok(())
}

fn validate_user_route_exit_conn(
    conn: &Connection,
    row: &Route,
    mut inb: Option<Inbound>,
) -> StoreResult<()> {
    if !row.enabled || !route_has_user_constraint(&row.rule_json) {
        return Ok(());
    }
    if settings_flag(&row.rule_json, "chain_managed") {
        return Ok(());
    }
    let inbound_id = route_rule_inbound_id(&row.rule_json);
    if inb.as_ref().map(|i| i.id.trim()) != Some(inbound_id.as_str()) && !inbound_id.is_empty() {
        if let Ok(got) = get_inbound_conn(conn, &inbound_id) {
            inb = Some(got);
        }
    }
    let rule = route_rule_map(&row.rule_json);
    let mut ids = Vec::with_capacity(2);
    let primary = rule_string(&rule, "primary_outbound_id");
    if !primary.is_empty() {
        ids.push(primary);
    } else {
        let oid = route_rule_outbound_id(&row.rule_json);
        if !oid.is_empty() {
            ids.push(oid);
        }
    }
    let backup = rule_string(&rule, "backup_outbound_id");
    if !backup.is_empty() {
        ids.push(backup);
    }
    if ids.is_empty() {
        return Err(StoreError::invalid("outbound required"));
    }
    let mut seen = HashSet::new();
    for raw in ids {
        let id = raw.trim();
        if id.is_empty() || !seen.insert(id.to_string()) {
            continue;
        }
        if route_managed_outbound_conn(conn, id) {
            continue;
        }
        route_outbound_ok_for_user_conn(conn, &row.node_uuid, id, inb.as_ref())?;
    }
    Ok(())
}

fn validate_chain_user_override_priority_conn(conn: &Connection, row: &Route) -> StoreResult<()> {
    if !row.enabled
        || !route_has_user_constraint(&row.rule_json)
        || settings_flag(&row.rule_json, "chain_managed")
    {
        return Ok(());
    }
    let inbound_id = route_rule_inbound_id(&row.rule_json);
    if inbound_id.is_empty() || !inbound_bound_to_chain_conn(conn, &inbound_id) {
        return Ok(());
    }
    let fallback = match managed_route_for_source_conn(conn, &inbound_id) {
        Ok(f) => f,
        Err(e) if e.is_not_found() => return Ok(()),
        Err(e) => return Err(e),
    };
    if !fallback.enabled {
        return Ok(());
    }
    if row.priority >= fallback.priority {
        return Err(StoreError::invalid(format!(
            "chain_user_priority {}",
            fallback.priority
        )));
    }
    Ok(())
}

pub(crate) fn validate_source_user_overrides_ahead_of_conn(
    conn: &Connection,
    source_id: &str,
    fallback_priority: i32,
) -> StoreResult<()> {
    let source_id = source_id.trim();
    if source_id.is_empty() {
        return Ok(());
    }
    let routes = list_routes_conn(conn, "")?;
    for row in routes {
        if !row.enabled || settings_flag(&row.rule_json, "chain_managed") {
            continue;
        }
        if !route_has_user_constraint(&row.rule_json) {
            continue;
        }
        if route_rule_inbound_id(&row.rule_json) != source_id {
            continue;
        }
        if row.priority >= fallback_priority {
            return Err(StoreError::invalid(format!(
                "chain_user_priority {fallback_priority}"
            )));
        }
    }
    Ok(())
}

fn validate_route_users_with_inbound_conn(
    conn: &Connection,
    row: &Route,
    user_ids: &[String],
    inb: Option<&Inbound>,
) -> StoreResult<()> {
    let inbound_id = route_rule_inbound_id(&row.rule_json);
    if inbound_id.is_empty() {
        return Err(StoreError::invalid("user_ids inbound required"));
    }
    let owned_inb;
    let inb = if let Some(existing) = inb.filter(|i| i.id.trim() == inbound_id) {
        existing
    } else {
        owned_inb = get_inbound_conn(conn, &inbound_id)
            .map_err(|_| StoreError::invalid("inbound required"))?;
        &owned_inb
    };
    if inb.node_uuid.trim() != row.node_uuid.trim() {
        return Err(StoreError::invalid("inbound required"));
    }
    if !core_supports_user_route(&inb.core, &inb.protocol) {
        return Err(StoreError::invalid("route_user_unsupported"));
    }
    for uid in user_ids {
        match get_user_conn(conn, uid) {
            Ok(_) => {}
            Err(e) if e.is_not_found() => return Err(StoreError::invalid("user not found")),
            Err(e) => return Err(e),
        }
        let granted: i64 = conn.query_row(
            "SELECT COUNT(*) FROM nodemgt_grants WHERE user_id = ?1 AND inbound_id = ?2",
            params![uid, &inbound_id],
            |r| r.get(0),
        )?;
        if granted == 0 {
            return Err(StoreError::invalid("user not granted"));
        }
    }
    Ok(())
}

fn inbound_core_of(core: &str) -> String {
    let c = core.trim().to_ascii_lowercase();
    if c.is_empty() {
        CORE_XRAY.to_string()
    } else {
        c
    }
}

fn inbound_protocol_of(protocol: &str) -> String {
    protocol.trim().to_ascii_lowercase()
}

fn user_route_exit_ids_conn(conn: &Connection, row: &Route) -> Vec<String> {
    let rule = route_rule_map(&row.rule_json);
    let mut ids = Vec::with_capacity(2);
    let primary = rule_string(&rule, "primary_outbound_id");
    if !primary.is_empty() {
        ids.push(primary);
    } else {
        let oid = route_rule_outbound_id(&row.rule_json);
        if !oid.is_empty() {
            ids.push(oid);
        }
    }
    let backup = rule_string(&rule, "backup_outbound_id");
    if !backup.is_empty() {
        ids.push(backup);
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut add = |id: &str| {
        let t = id.trim();
        if !t.is_empty() && seen.insert(t.to_string()) {
            out.push(t.to_string());
        }
    };
    for id in ids {
        let id = id.trim();
        if id.is_empty() {
            continue;
        }
        if route_managed_outbound_conn(conn, id) {
            if let Ok(ob) = get_outbound_conn(conn, id) {
                for m in settings_string_list(&ob.settings_json, "member_ids") {
                    add(&m);
                }
            }
            continue;
        }
        add(id);
    }
    out
}

fn validate_user_route_outbound_core_conn(
    conn: &Connection,
    row: &Route,
    inb: &Inbound,
) -> StoreResult<()> {
    if settings_flag(&row.rule_json, "chain_managed") {
        return Ok(());
    }
    for id in user_route_exit_ids_conn(conn, row) {
        if id == "direct" || id == "block" {
            continue;
        }
        if let Ok(ob) = get_outbound_conn(conn, &id) {
            if !core_outbound_compatible(&inb.core, &ob.core, &ob.protocol) {
                return Err(StoreError::invalid("outbound core mismatch"));
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_user_routes_against_inbound_conn(
    conn: &Connection,
    inb: &Inbound,
) -> StoreResult<()> {
    if inb.id.trim().is_empty() {
        return Ok(());
    }
    let existing = match get_inbound_conn(conn, &inb.id) {
        Ok(e) => e,
        Err(e) if e.is_not_found() => return Ok(()),
        Err(e) => return Err(e),
    };
    let core_changed = inbound_core_of(&existing.core) != inbound_core_of(&inb.core);
    let proto_changed = inbound_protocol_of(&existing.protocol) != inbound_protocol_of(&inb.protocol);
    if !core_changed && !proto_changed {
        return Ok(());
    }
    let routes = list_routes_conn(conn, &inb.node_uuid)?;
    let supported = core_supports_user_route(&inb.core, &inb.protocol);
    for row in routes {
        if !row.enabled
            || route_rule_inbound_id(&row.rule_json) != inb.id
            || !route_has_user_constraint(&row.rule_json)
        {
            continue;
        }
        if !supported {
            return Err(StoreError::invalid("route_user_unsupported"));
        }
        if core_changed {
            validate_user_route_outbound_core_conn(conn, &row, inb)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Per-route HA failover (1:1 nodemgt/store/route_ha.go)
// ---------------------------------------------------------------------------

pub(crate) fn upsert_user_route_conn(conn: &Connection, row: &mut Route) -> StoreResult<()> {
    if settings_flag(&row.rule_json, "chain_managed") {
        return upsert_route_conn(conn, row);
    }
    apply_route_ha_conn(conn, row)
}

pub(crate) fn route_managed_outbound_conn(conn: &Connection, id: &str) -> bool {
    get_outbound_conn(conn, id)
        .map(|row| settings_flag(&row.settings_json, "route_managed"))
        .unwrap_or(false)
}

fn apply_route_ha_conn(conn: &Connection, row: &mut Route) -> StoreResult<()> {
    if row.id.is_empty() {
        row.id = new_id();
    }
    let mut existing_group = String::new();
    match get_route_conn(conn, &row.id) {
        Ok(existing) => {
            existing_group = settings_string(&existing.rule_json, "group_outbound_id");
            if is_zero_time(&row.created_at) {
                row.created_at = existing.created_at;
            }
        }
        Err(e) if e.is_not_found() => {}
        Err(e) => return Err(e),
    }

    let mut rule = route_rule_map(&row.rule_json);
    let strategy = normalize_route_strategy(&rule_string(&rule, "strategy"));
    let mut primary = rule_string(&rule, "primary_outbound_id");
    if primary.is_empty() {
        primary = rule_string(&rule, "outbound_id");
    }
    if primary.is_empty() {
        return Err(StoreError::invalid("outbound required"));
    }
    let backup_raw = rule_string(&rule, "backup_outbound_id");
    let backup_direct =
        rule_bool(&rule, "backup_direct") || backup_raw.eq_ignore_ascii_case("direct");
    let backup = if backup_direct {
        String::new()
    } else {
        backup_raw
    };
    let mut fallback = rule_bool(&rule, "fallback_direct");

    if strategy != CHAIN_STRATEGY_FAILOVER {
        drop_route_group_conn(conn, &existing_group)?;
        rule.insert("strategy".into(), json!(CHAIN_STRATEGY_NONE));
        rule.insert("outbound_id".into(), json!(primary));
        rule.insert("primary_outbound_id".into(), json!(primary));
        rule.remove("backup_outbound_id");
        rule.remove("backup_direct");
        rule.remove("fallback_direct");
        rule.remove("group_outbound_id");
        row.rule_json = marshal_route_rule(&rule);
        return upsert_route_conn(conn, row);
    }

    if backup_direct {
        fallback = false;
    } else if backup.is_empty() || backup == primary {
        return Err(StoreError::invalid("route_backup_required"));
    }

    let mut members = vec![primary.clone()];
    if !backup_direct {
        route_outbound_ok_conn(conn, &row.node_uuid, &backup)?;
        members.push(backup.clone());
    }
    route_outbound_ok_conn(conn, &row.node_uuid, &primary)?;

    let group = upsert_route_group_outbound_conn(
        conn,
        row,
        &existing_group,
        &members,
        backup_direct,
        fallback,
    )?;
    rule.insert("strategy".into(), json!(CHAIN_STRATEGY_FAILOVER));
    rule.insert("outbound_id".into(), json!(group.id));
    rule.insert("primary_outbound_id".into(), json!(primary));
    rule.insert("backup_direct".into(), json!(backup_direct));
    rule.insert("fallback_direct".into(), json!(fallback && !backup_direct));
    rule.insert("group_outbound_id".into(), json!(group.id));
    if backup_direct {
        rule.remove("backup_outbound_id");
    } else {
        rule.insert("backup_outbound_id".into(), json!(backup));
    }
    row.rule_json = marshal_route_rule(&rule);
    upsert_route_conn(conn, row)
}

fn route_outbound_ok_conn(conn: &Connection, node_uuid: &str, id: &str) -> StoreResult<()> {
    let id = id.trim();
    if id.is_empty() {
        return Err(StoreError::invalid("outbound required"));
    }
    if id == "direct" || id == "block" {
        return Ok(());
    }
    let row = get_outbound_conn(conn, id)?;
    if settings_flag(&row.settings_json, "chain_managed")
        || settings_flag(&row.settings_json, "route_managed")
    {
        return Err(StoreError::invalid("outbound required"));
    }
    if row.node_uuid.trim() != node_uuid.trim() {
        return Err(StoreError::invalid("outbound required"));
    }
    if !row.enabled {
        return Err(StoreError::invalid("outbound disabled"));
    }
    Ok(())
}

pub(crate) fn outbound_used_by_enabled_ha_conn(conn: &Connection, id: &str) -> StoreResult<()> {
    let id = id.trim();
    if id.is_empty() || id == "direct" || id == "block" {
        return Ok(());
    }
    let routes = list_routes_conn(conn, "")?;
    for row in routes {
        if !row.enabled || settings_flag(&row.rule_json, "chain_managed") {
            continue;
        }
        let rule = route_rule_map(&row.rule_json);
        if normalize_route_strategy(&rule_string(&rule, "strategy")) != CHAIN_STRATEGY_FAILOVER {
            continue;
        }
        if settings_string(&row.rule_json, "primary_outbound_id") == id
            || settings_string(&row.rule_json, "backup_outbound_id") == id
        {
            return Err(StoreError::conflict("outbound in use"));
        }
    }
    Ok(())
}

fn upsert_route_group_outbound_conn(
    conn: &Connection,
    route: &Route,
    existing_id: &str,
    members: &[String],
    backup_direct: bool,
    fallback: bool,
) -> StoreResult<Outbound> {
    let settings = json!({
        "route_id": route.id,
        "route_managed": true,
        "chain_group": true,
        "strategy": CHAIN_STRATEGY_FAILOVER,
        "backup_direct": backup_direct,
        "fallback_direct": fallback && !backup_direct,
        "member_ids": members,
        "interval": "1m",
    })
    .to_string();
    let mut row = Outbound {
        node_uuid: route.node_uuid.clone(),
        core: route_group_core_conn(conn, &route.node_uuid, &members[0]),
        name: format!("route-{}", short_id(&route.id)),
        protocol: "failover".to_string(),
        settings_json: settings,
        enabled: route.enabled,
        ..Default::default()
    };
    if !existing_id.is_empty() {
        match get_outbound_conn(conn, existing_id) {
            Ok(existing) if settings_flag(&existing.settings_json, "route_managed") => {
                row.id = existing.id.clone();
                row.created_at = existing.created_at;
                row.name = existing.name.clone();
                if outbound_config_equal(&existing, &row) {
                    return Ok(existing);
                }
            }
            Ok(_) => {}
            Err(e) if e.is_not_found() => {}
            Err(e) => return Err(e),
        }
    }
    upsert_outbound_conn(conn, &mut row)?;
    Ok(row)
}

fn route_group_core_conn(conn: &Connection, node_uuid: &str, primary_id: &str) -> String {
    if let Ok(ob) = get_outbound_conn(conn, primary_id) {
        if !ob.core.trim().is_empty() {
            return ob.core;
        }
    }
    if let Ok(ins) = list_inbounds_conn(conn, node_uuid) {
        for inb in ins {
            if !inb.core.trim().is_empty() {
                return inb.core;
            }
        }
    }
    CORE_XRAY.to_string()
}

pub(crate) fn drop_route_group_conn(conn: &Connection, id: &str) -> StoreResult<()> {
    let id = id.trim();
    if id.is_empty() || !route_managed_outbound_conn(conn, id) {
        return Ok(());
    }
    conn.execute("DELETE FROM nodemgt_outbounds WHERE id = ?1", [id])?;
    Ok(())
}

pub(crate) fn delete_routes_using_outbound_conn(conn: &Connection, id: &str) -> StoreResult<()> {
    let routes = list_routes_conn(conn, "")?;
    for row in routes {
        if !route_refers_outbound(&row.rule_json, id) {
            continue;
        }
        let group_id = settings_string(&row.rule_json, "group_outbound_id");
        conn.execute("DELETE FROM nodemgt_routes WHERE id = ?1", [&row.id])?;
        if !group_id.is_empty() && group_id != id {
            conn.execute("DELETE FROM nodemgt_outbounds WHERE id = ?1", [&group_id])?;
        }
    }
    Ok(())
}

fn route_refers_outbound(rule_json: &str, id: &str) -> bool {
    let id = id.trim();
    if id.is_empty() {
        return false;
    }
    if route_rule_outbound_id(rule_json) == id {
        return true;
    }
    for key in ["primary_outbound_id", "backup_outbound_id", "group_outbound_id"] {
        if settings_string(rule_json, key) == id {
            return true;
        }
    }
    false
}

fn normalize_route_strategy(raw: &str) -> &'static str {
    if raw.trim().eq_ignore_ascii_case(CHAIN_STRATEGY_FAILOVER) {
        CHAIN_STRATEGY_FAILOVER
    } else {
        CHAIN_STRATEGY_NONE
    }
}

fn route_rule_map(raw: &str) -> Map<String, Value> {
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Object(m)) => m,
        _ => Map::new(),
    }
}

fn marshal_route_rule(rule: &Map<String, Value>) -> String {
    serde_json::to_string(&Value::Object(rule.clone())).unwrap_or_else(|_| "{}".to_string())
}

fn rule_string(rule: &Map<String, Value>, key: &str) -> String {
    rule.get(key)
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn rule_bool(rule: &Map<String, Value>, key: &str) -> bool {
    match rule.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s.eq_ignore_ascii_case("true") || s == "1",
        _ => false,
    }
}
