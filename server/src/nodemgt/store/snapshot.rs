use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rusqlite::Connection;
use serde::Serialize;
use serde_json::{json, Value};

use crate::database::dbcore::{format_db_time, parse_db_time, parse_db_time_opt};
use crate::nodemgt::inboundcfg;
use crate::nodemgt::models::{Assignment, Credential, Grant, NodeUser, Plan};
use crate::nodemgt::store::{
    get_user_conn, list_certs_conn, list_grants_conn, list_inbounds_conn, list_outbounds_conn,
    list_routes_conn, list_users_conn, node_dial_stack_conn, now, open_inbound_secrets_strict,
    open_outbound_secrets_strict, placeholders, row_to_user, StoreError, StoreResult,
    LEDGER_REASON_USAGE_DEDUP, SQLITE_CHUNK_SIZE, USER_SELECT_COLS,
};
use crate::utils::secretcrypt;

#[derive(Debug, Clone, Serialize)]
struct SnapshotCredential {
    id: String,
    kind: String,
    uuid: String,
    secret: String,
    enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize)]
struct SnapshotUser {
    #[serde(flatten)]
    user: NodeUser,
    inbound_ids: Vec<String>,
    credentials: Vec<SnapshotCredential>,
}

pub(crate) fn list_users_on_node_conn(
    conn: &Connection,
    node_uuid: &str,
) -> StoreResult<Vec<NodeUser>> {
    if node_uuid.trim().is_empty() {
        return list_users_conn(conn, "");
    }
    let inbounds = list_inbounds_conn(conn, node_uuid)?;
    let inbound_ids: Vec<String> = inbounds.into_iter().map(|i| i.id).collect();
    let mut granted = Vec::new();
    if !inbound_ids.is_empty() {
        let mut seen = HashSet::new();
        for chunk in inbound_ids.chunks(SQLITE_CHUNK_SIZE) {
            let ph = placeholders(chunk.len());
            let p: Vec<&dyn rusqlite::ToSql> =
                chunk.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
            let sql =
                format!("SELECT DISTINCT user_id FROM nodemgt_grants WHERE inbound_id IN ({ph})");
            let mut stmt = conn.prepare(&sql)?;
            for item in stmt.query_map(p.as_slice(), |r| r.get::<_, String>(0))? {
                let uid = item?;
                if seen.insert(uid.clone()) {
                    granted.push(uid);
                }
            }
        }
    }
    if granted.is_empty() {
        return list_users_conn(conn, node_uuid);
    }
    let direct = list_users_conn(conn, node_uuid)?;
    let mut by_id: HashMap<String, NodeUser> = direct
        .into_iter()
        .map(|u| (u.id.clone(), u))
        .collect();
    for chunk in granted.chunks(SQLITE_CHUNK_SIZE) {
        let ph = placeholders(chunk.len());
        let p: Vec<&dyn rusqlite::ToSql> =
            chunk.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
        let sql = format!("SELECT {USER_SELECT_COLS} FROM nodemgt_node_users WHERE id IN ({ph})");
        let mut stmt = conn.prepare(&sql)?;
        for item in stmt.query_map(p.as_slice(), row_to_user)? {
            let u = item?;
            by_id.insert(u.id.clone(), u);
        }
    }
    let mut rows: Vec<NodeUser> = by_id.into_values().collect();
    rows.sort_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.id.cmp(&b.id)));
    Ok(rows)
}

pub(crate) fn node_ids_for_user_conn(
    conn: &Connection,
    user_id: &str,
) -> StoreResult<Vec<String>> {
    let mut seen: HashSet<String> = HashSet::new();
    match get_user_conn(conn, user_id) {
        Ok(user) => {
            if !user.node_uuid.trim().is_empty() {
                seen.insert(user.node_uuid);
            }
        }
        Err(e) if e.is_not_found() => {}
        Err(e) => return Err(e),
    }
    let grants = list_grants_conn(conn, user_id)?;
    if grants.is_empty() {
        return Ok(seen.into_iter().collect());
    }
    let ids: Vec<String> = grants.into_iter().map(|g| g.inbound_id).collect();
    for chunk in ids.chunks(SQLITE_CHUNK_SIZE) {
        let ph = placeholders(chunk.len());
        let p: Vec<&dyn rusqlite::ToSql> =
            chunk.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
        let sql = format!("SELECT node_uuid FROM nodemgt_inbounds WHERE id IN ({ph})");
        let mut stmt = conn.prepare(&sql)?;
        for item in stmt.query_map(p.as_slice(), |r| r.get::<_, String>(0))? {
            let nu = item?;
            if !nu.is_empty() {
                seen.insert(nu);
            }
        }
    }
    Ok(seen.into_iter().collect())
}

pub(crate) fn user_on_node_conn(
    conn: &Connection,
    user_id: &str,
    node_uuid: &str,
) -> StoreResult<()> {
    if node_uuid.trim().is_empty() {
        return Ok(());
    }
    let nodes = node_ids_for_user_conn(conn, user_id)?;
    if nodes.iter().any(|id| id == node_uuid) {
        Ok(())
    } else {
        Err(StoreError::forbidden(""))
    }
}

pub(crate) fn node_snapshot_conn(conn: &Connection, node_uuid: &str) -> StoreResult<Value> {
    let mut inbounds = list_inbounds_conn(conn, node_uuid)?;
    for inb in &mut inbounds {
        *inb = open_inbound_secrets_strict(inb.clone())?;
    }
    let mut outbounds = list_outbounds_conn(conn, node_uuid)?;
    for ob in &mut outbounds {
        *ob = open_outbound_secrets_strict(ob.clone())?;
    }
    let routes = list_routes_conn(conn, node_uuid)?;
    let users = list_users_on_node_conn(conn, node_uuid)?;

    let inbound_ids: HashSet<String> = inbounds.iter().map(|i| i.id.clone()).collect();
    let user_ids: Vec<String> = users.iter().map(|u| u.id.clone()).collect();

    let mut grants_by_user: HashMap<String, Vec<Grant>> = HashMap::new();
    let mut creds_by_user: HashMap<String, Vec<Credential>> = HashMap::new();
    let mut latest_asg: HashMap<String, Assignment> = HashMap::new();
    let mut plan_id_set: HashSet<String> = HashSet::new();

    if !user_ids.is_empty() {
        for chunk in user_ids.chunks(SQLITE_CHUNK_SIZE) {
            let ph = placeholders(chunk.len());
            let p: Vec<&dyn rusqlite::ToSql> =
                chunk.iter().map(|s| s as &dyn rusqlite::ToSql).collect();

            // Grants
            let sql = format!(
                "SELECT id, user_id, inbound_id, created_at FROM nodemgt_grants WHERE user_id IN ({ph}) ORDER BY created_at ASC"
            );
            let mut stmt = conn.prepare(&sql)?;
            for item in stmt.query_map(p.as_slice(), |r| {
                Ok(Grant {
                    id: r.get(0)?,
                    user_id: r.get(1)?,
                    inbound_id: r.get(2)?,
                    created_at: parse_db_time(r.get(3)?),
                })
            })? {
                let g = item?;
                grants_by_user.entry(g.user_id.clone()).or_default().push(g);
            }

            // Credentials (strict decrypt)
            let sql = format!(
                "SELECT id, user_id, kind, secret_hash, secret_hint, secret_material, uuid, enabled, expires_at, created_at, updated_at
                 FROM nodemgt_credentials WHERE user_id IN ({ph}) ORDER BY created_at ASC"
            );
            let mut stmt = conn.prepare(&sql)?;
            for item in stmt.query_map(p.as_slice(), |r| {
                Ok(Credential {
                    id: r.get(0)?,
                    user_id: r.get(1)?,
                    kind: r.get(2)?,
                    secret_hash: r.get(3)?,
                    secret_hint: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                    secret_material: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
                    uuid: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
                    enabled: r.get::<_, i64>(7)? != 0,
                    expires_at: parse_db_time_opt(r.get(8)?),
                    created_at: parse_db_time(r.get(9)?),
                    updated_at: parse_db_time(r.get(10)?),
                })
            })? {
                let mut c = item?;
                c.secret_material = secretcrypt::decrypt(&c.secret_material).map_err(|e| {
                    StoreError::internal(format!("decrypt credential {}: {e}", c.id))
                })?;
                creds_by_user.entry(c.user_id.clone()).or_default().push(c);
            }

            // Assignments
            let sql = format!(
                "SELECT id, user_id, plan_id, starts_at, ends_at, traffic_bytes, rate_limit_bps, device_limit, operation_id, created_at, updated_at
                 FROM nodemgt_assignments WHERE user_id IN ({ph}) ORDER BY created_at DESC"
            );
            let mut stmt = conn.prepare(&sql)?;
            for item in stmt.query_map(p.as_slice(), |r| {
                Ok(Assignment {
                    id: r.get(0)?,
                    user_id: r.get(1)?,
                    plan_id: r.get(2)?,
                    starts_at: parse_db_time(r.get(3)?),
                    ends_at: parse_db_time_opt(r.get(4)?),
                    traffic_bytes: r.get(5)?,
                    rate_limit_bps: r.get(6)?,
                    device_limit: r.get(7)?,
                    operation_id: r.get::<_, Option<String>>(8)?.unwrap_or_default(),
                    created_at: parse_db_time(r.get(9)?),
                    updated_at: parse_db_time(r.get(10)?),
                })
            })? {
                let a = item?;
                if !latest_asg.contains_key(&a.user_id) {
                    if !a.plan_id.is_empty() {
                        plan_id_set.insert(a.plan_id.clone());
                    }
                    latest_asg.insert(a.user_id.clone(), a);
                }
            }
        }
    }

    let mut plan_by_id: HashMap<String, Plan> = HashMap::new();
    let plan_ids: Vec<String> = plan_id_set.into_iter().collect();
    for chunk in plan_ids.chunks(SQLITE_CHUNK_SIZE) {
        let ph = placeholders(chunk.len());
        let p: Vec<&dyn rusqlite::ToSql> =
            chunk.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
        let sql = format!(
            "SELECT id, name, traffic_bytes, duration_days, rate_limit_bps, device_limit, shared_pool, created_at, updated_at
             FROM nodemgt_plans WHERE id IN ({ph})"
        );
        let mut stmt = conn.prepare(&sql)?;
        for item in stmt.query_map(p.as_slice(), |r| {
            Ok(Plan {
                id: r.get(0)?,
                name: r.get(1)?,
                traffic_bytes: r.get(2)?,
                duration_days: r.get(3)?,
                rate_limit_bps: r.get(4)?,
                device_limit: r.get(5)?,
                shared_pool: r.get::<_, i64>(6)? != 0,
                created_at: parse_db_time(r.get(7)?),
                updated_at: parse_db_time(r.get(8)?),
            })
        })? {
            let plan = item?;
            plan_by_id.insert(plan.id.clone(), plan);
        }
    }

    let at = now();
    let mut acked_usage_ops: Vec<String> = Vec::new();
    if !user_ids.is_empty() {
        let cutoff = format_db_time(at - ChronoDuration::hours(2));
        let mut seen_ops: HashSet<String> = HashSet::new();
        for chunk in user_ids.chunks(SQLITE_CHUNK_SIZE) {
            let ph = placeholders(chunk.len());
            let mut p: Vec<Box<dyn rusqlite::ToSql>> = chunk
                .iter()
                .map(|s| Box::new(s.clone()) as Box<dyn rusqlite::ToSql>)
                .collect();
            p.push(Box::new(LEDGER_REASON_USAGE_DEDUP.to_string()));
            p.push(Box::new(cutoff.clone()));
            let refs: Vec<&dyn rusqlite::ToSql> = p.iter().map(|b| b.as_ref()).collect();
            let reason_idx = chunk.len() + 1;
            let cutoff_idx = chunk.len() + 2;
            let sql = format!(
                "SELECT op_id FROM nodemgt_quota_ledger
                 WHERE user_id IN ({ph}) AND reason = ?{reason_idx} AND created_at >= ?{cutoff_idx}"
            );
            let mut stmt = conn.prepare(&sql)?;
            for item in stmt.query_map(refs.as_slice(), |r| r.get::<_, Option<String>>(0))? {
                if let Some(op) = item? {
                    if !op.is_empty() && seen_ops.insert(op.clone()) {
                        acked_usage_ops.push(op);
                    }
                }
            }
        }
    }

    let mut snap_users = Vec::with_capacity(users.len());
    for u in users {
        let uid = u.id.clone();
        let mut view = SnapshotUser {
            user: u,
            inbound_ids: Vec::new(),
            credentials: Vec::new(),
        };
        if let Some(grants) = grants_by_user.get(&uid) {
            for g in grants {
                if inbound_ids.contains(&g.inbound_id) {
                    view.inbound_ids.push(g.inbound_id.clone());
                }
            }
        }
        if let Some(creds) = creds_by_user.get(&uid) {
            for c in creds {
                let secret = if c.secret_material.is_empty() {
                    c.uuid.clone()
                } else {
                    c.secret_material.clone()
                };
                view.credentials.push(SnapshotCredential {
                    id: c.id.clone(),
                    kind: c.kind.clone(),
                    uuid: c.uuid.clone(),
                    secret,
                    enabled: c.enabled,
                    expires_at: c.expires_at,
                });
            }
        }
        if view.user.rate_limit_bps <= 0 {
            if let Some(asg) = latest_asg.get(&uid) {
                if asg.ends_at.map(|e| e > at).unwrap_or(true) {
                    if let Some(plan) = plan_by_id.get(&asg.plan_id) {
                        view.user.rate_limit_bps = plan.rate_limit_bps;
                    }
                }
            }
        }
        snap_users.push(view);
    }

    let certs = list_certs_conn(conn, node_uuid)?;
    for inb in &mut inbounds {
        inb.settings_json = inboundcfg::normalize_sniff_settings_json(&inb.settings_json);
    }
    let dial_stack = node_dial_stack_conn(conn, node_uuid);
    Ok(json!({
        "node_uuid": node_uuid,
        "acked_usage_ops": acked_usage_ops,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routes": routes,
        "users": snap_users,
        "certs": certs,
        "dial_stack": dial_stack,
    }))
}
