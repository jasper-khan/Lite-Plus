use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rusqlite::{params, Connection};
use serde_json::json;

use crate::database::dbcore::format_db_time;
use crate::nodemgt::control::{enqueue_sync_quota_conn, NodeMgtControl};
use crate::nodemgt::models::*;
use crate::nodemgt::store::snapshot::{node_ids_for_user_conn, node_snapshot_conn};
use crate::nodemgt::store::{
    add_ledger_conn, apply_user_traffic_reset_conn, delete_assignments_conn, enqueue_command_conn,
    find_assignment_by_op_conn, get_plan_conn, get_user_conn, list_assignments_conn,
    save_assignment_conn, upsert_user_conn, usage_batch_seen_conn, usage_dedup_op_id, NodeMgtStore,
    StoreError, StoreResult, UserPresence,
};

pub struct NodeMgtOps {
    pub store: Arc<NodeMgtStore>,
    pub control: Arc<NodeMgtControl>,
}

impl NodeMgtOps {
    pub fn new(store: Arc<NodeMgtStore>, control: Arc<NodeMgtControl>) -> Arc<Self> {
        Arc::new(Self { store, control })
    }

    pub fn assign(
        &self,
        _actor: &str,
        user_id: &str,
        plan_id: &str,
        operation_id: &str,
        at: DateTime<Utc>,
    ) -> StoreResult<Assignment> {
        let operation_id = ensure_op_id(operation_id);
        match self.store.find_assignment_by_op(&operation_id) {
            Ok(existing) => {
                self.store.with_tx(|conn| {
                    enqueue_user_sync_conn(conn, &existing.user_id, "applyConfig", &operation_id)
                })?;
                return Ok(existing);
            }
            Err(e) if e.is_not_found() => {}
            Err(e) => return Err(e),
        }

        let mut user = self.store.get_user(user_id)?;
        let plan = self.store.get_plan(plan_id)?;
        let ends = at + ChronoDuration::days(plan.duration_days as i64);
        let mut asg = Assignment {
            user_id: user.id.clone(),
            plan_id: plan.id.clone(),
            starts_at: at,
            ends_at: Some(ends),
            traffic_bytes: plan.traffic_bytes,
            rate_limit_bps: plan.rate_limit_bps,
            device_limit: plan.device_limit,
            operation_id: operation_id.clone(),
            ..Default::default()
        };
        let existing = self.store.list_assignments(&user.id)?;
        let was_disabled = user.status == USER_DISABLED;
        user.quota_bytes = plan.traffic_bytes;
        user.rate_limit_bps = plan.rate_limit_bps;
        user.device_limit = plan.device_limit;
        user.expires_at = Some(ends);
        if existing.is_empty() {
            user.used_bytes = 0;
        }
        if !was_disabled {
            user.status = USER_ACTIVE.to_string();
        }

        self.store.with_tx(|conn| {
            upsert_user_conn(conn, &mut user)?;
            save_assignment_conn(conn, &mut asg)?;
            match add_ledger_conn(
                conn,
                &user.id,
                "assign",
                &format!("{operation_id}-grant"),
                plan.traffic_bytes,
            ) {
                Ok(()) => {}
                Err(e) if e.is_conflict() => {}
                Err(e) => return Err(e),
            }
            Ok(())
        })?;

        self.store.with_tx(|conn| {
            enqueue_user_sync_conn(conn, &user.id, "applyConfig", &operation_id)
        })?;
        Ok(asg)
    }

    pub fn apply_plan_to_assignees(
        &self,
        _actor: &str,
        plan_id: &str,
        operation_id: &str,
        at: Option<DateTime<Utc>>,
        prev_duration_days: i32,
    ) -> StoreResult<Vec<String>> {
        let plan_id = plan_id.trim();
        if plan_id.is_empty() {
            return Err(StoreError::invalid("plan required"));
        }
        let _at = at.unwrap_or_else(Utc::now);
        let plan = self.store.get_plan(plan_id)?;
        let asgs = self.store.list_assignments("")?;
        let mut latest: HashMap<String, Assignment> = HashMap::new();
        for asg in asgs {
            latest.entry(asg.user_id.clone()).or_insert(asg);
        }
        let mut affected = Vec::new();
        for (user_id, asg) in latest {
            if asg.plan_id != plan.id {
                continue;
            }
            let mut user = self.store.get_user(&user_id)?;
            let mut next = asg;
            next.traffic_bytes = plan.traffic_bytes;
            next.rate_limit_bps = plan.rate_limit_bps;
            next.device_limit = plan.device_limit;
            if prev_duration_days > 0 && prev_duration_days != plan.duration_days {
                if let Some(ends) = next.ends_at {
                    next.ends_at =
                        Some(ends + ChronoDuration::days((plan.duration_days - prev_duration_days) as i64));
                }
            }
            user.quota_bytes = plan.traffic_bytes;
            user.rate_limit_bps = plan.rate_limit_bps;
            user.device_limit = plan.device_limit;
            if let Some(ends) = next.ends_at {
                user.expires_at = Some(ends);
            }
            let op = if operation_id.trim().is_empty() {
                ensure_op_id("")
            } else {
                ensure_op_id(&format!("{}-{}", operation_id.trim(), user.id))
            };
            self.store.with_tx(|conn| {
                upsert_user_conn(conn, &mut user)?;
                save_assignment_conn(conn, &mut next)?;
                enqueue_user_sync_conn(conn, &user.id, "applyConfig", &op)
            })?;
            affected.push(user.id);
        }
        Ok(affected)
    }

    pub fn unassign(&self, _actor: &str, user_id: &str, operation_id: &str) -> StoreResult<()> {
        let user_id = user_id.trim();
        if user_id.is_empty() {
            return Err(StoreError::invalid("user required"));
        }
        let _ = self.store.get_user(user_id)?;
        let operation_id = ensure_op_id(operation_id);
        self.store.with_tx(|conn| {
            delete_assignments_conn(conn, user_id)?;
            conn.execute(
                "UPDATE nodemgt_node_users SET quota_bytes = 0, updated_at = ?1 WHERE id = ?2",
                params![format_db_time(Utc::now()), user_id],
            )?;
            Ok(())
        })?;
        self.store.with_tx(|conn| {
            enqueue_user_sync_conn(conn, user_id, "applyConfig", &operation_id)
        })
    }

    pub fn unassign_plan(
        &self,
        actor: &str,
        plan_id: &str,
        operation_id: &str,
    ) -> StoreResult<Vec<String>> {
        let plan_id = plan_id.trim();
        if plan_id.is_empty() {
            return Err(StoreError::invalid("plan required"));
        }
        let asgs = self.store.list_assignments("")?;
        let mut seen = HashSet::new();
        let mut affected = Vec::new();
        for asg in asgs {
            if asg.plan_id != plan_id || !seen.insert(asg.user_id.clone()) {
                continue;
            }
            self.unassign(actor, &asg.user_id, &ensure_op_id(operation_id))?;
            affected.push(asg.user_id);
        }
        Ok(affected)
    }

    pub fn renew(
        &self,
        _actor: &str,
        user_id: &str,
        operation_id: &str,
        at: DateTime<Utc>,
    ) -> StoreResult<Assignment> {
        let operation_id = ensure_op_id(operation_id);
        match self.store.find_assignment_by_op(&operation_id) {
            Ok(existing) => return Ok(existing),
            Err(e) if e.is_not_found() => {}
            Err(e) => return Err(e),
        }
        let list = self.store.list_assignments(user_id)?;
        if list.is_empty() {
            return Err(StoreError::invalid("no assignment"));
        }
        let latest = &list[0];
        let plan = self.store.get_plan(&latest.plan_id)?;
        let base = match latest.ends_at {
            Some(e) if e > at => e,
            _ => at,
        };
        let ends = base + ChronoDuration::days(plan.duration_days as i64);
        let mut asg = Assignment {
            user_id: user_id.to_string(),
            plan_id: plan.id.clone(),
            starts_at: at,
            ends_at: Some(ends),
            traffic_bytes: plan.traffic_bytes,
            rate_limit_bps: plan.rate_limit_bps,
            device_limit: plan.device_limit,
            operation_id: operation_id.clone(),
            ..Default::default()
        };
        let mut user = self.store.get_user(user_id)?;
        user.expires_at = Some(ends);
        if user.status == USER_EXPIRED {
            user.status = USER_ACTIVE.to_string();
        }
        self.store.with_tx(|conn| {
            upsert_user_conn(conn, &mut user)?;
            save_assignment_conn(conn, &mut asg)?;
            enqueue_user_sync_conn(conn, &user.id, "applyConfig", &operation_id)
        })?;
        Ok(asg)
    }

    pub fn topup(
        &self,
        _actor: &str,
        user_id: &str,
        operation_id: &str,
        extra_bytes: i64,
    ) -> StoreResult<()> {
        if extra_bytes == 0 {
            return Err(StoreError::invalid("extra_bytes"));
        }
        let operation_id = ensure_op_id(operation_id);
        self.store.with_tx(|conn| {
            match add_ledger_conn(conn, user_id, "topup", &operation_id, extra_bytes) {
                Ok(()) => {}
                Err(e) if e.is_conflict() => return Ok(()),
                Err(e) => return Err(e),
            }
            conn.execute(
                "UPDATE nodemgt_node_users SET quota_bytes = quota_bytes + ?1 WHERE id = ?2",
                params![extra_bytes, user_id],
            )?;
            enqueue_user_sync_conn(conn, user_id, "syncQuota", &operation_id)
        })
    }

    pub fn modify(
        &self,
        _actor: &str,
        user_id: &str,
        operation_id: &str,
        quota: Option<i64>,
        rate: Option<i64>,
        devices: Option<i32>,
        expires: Option<DateTime<Utc>>,
    ) -> StoreResult<()> {
        let mut user = self.store.get_user(user_id)?;
        if let Some(q) = quota {
            user.quota_bytes = q;
        }
        if let Some(r) = rate {
            user.rate_limit_bps = r;
        }
        if let Some(d) = devices {
            if d < 0 {
                return Err(StoreError::invalid("device_limit must be >= 0"));
            }
            user.device_limit = d;
        }
        if let Some(e) = expires {
            user.expires_at = Some(e);
        }
        self.store.upsert_user(&mut user)?;
        let op = ensure_op_id(operation_id);
        self.store
            .with_tx(|conn| enqueue_user_sync_conn(conn, &user.id, "applyConfig", &op))
    }

    pub fn disable(&self, _actor: &str, user_id: &str, operation_id: &str) -> StoreResult<()> {
        self.store.set_user_status(user_id, USER_DISABLED)?;
        let user = self.store.get_user(user_id)?;
        let op = ensure_op_id(operation_id);
        self.store
            .with_tx(|conn| enqueue_user_sync_conn(conn, &user.id, "revokeUser", &op))
    }

    pub fn record_presence_from_node(
        &self,
        node_uuid: &str,
        users: &[UserPresence],
    ) -> StoreResult<()> {
        for user in users {
            match self
                .store
                .record_user_presence(node_uuid, &user.user_id, user.online, &user.ips)
            {
                Ok(()) => {}
                Err(e) if e.is_forbidden() || e.is_not_found() => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub fn record_usage(&self, user_id: &str, bytes: i64) -> StoreResult<()> {
        self.record_usage_from_node("", user_id, bytes, "")
    }

    pub fn record_usage_from_node(
        &self,
        node_uuid: &str,
        user_id: &str,
        bytes: i64,
        batch_id: &str,
    ) -> StoreResult<()> {
        if bytes <= 0 {
            return Ok(());
        }
        self.store.user_on_node(user_id, node_uuid)?;
        let batch_id = if batch_id.trim().is_empty() {
            uuid::Uuid::new_v4().to_string()
        } else {
            batch_id.to_string()
        };

        let push_targets = self.store.with_tx(|conn| {
            let mut targets = Vec::new();
            let before = get_user_conn(conn, user_id)?;
            let mut prev_used = before.used_bytes;

            let legacy_op = if !user_id.trim().is_empty() {
                format!("{user_id}:{batch_id}")
            } else {
                batch_id.clone()
            };
            if node_uuid.trim().is_empty() && usage_batch_seen_conn(conn, user_id, &legacy_op)? {
                return Ok(targets);
            }

            let dedup_op = usage_dedup_op_id(node_uuid, &batch_id, user_id);
            if !node_uuid.trim().is_empty() && before.last_usage_op == dedup_op {
                return Ok(targets);
            }
            match add_ledger_conn(conn, user_id, "usage_dedup", &dedup_op, bytes) {
                Ok(()) => {}
                Err(e) if e.is_conflict() => return Ok(targets),
                Err(e) => return Err(e),
            }

            let reset = apply_user_traffic_reset_conn(conn, user_id, Utc::now())?;
            if reset {
                prev_used = 0;
            }

            let last_op = if !node_uuid.trim().is_empty() {
                &dedup_op
            } else {
                &legacy_op
            };
            let affected = conn.execute(
                "UPDATE nodemgt_node_users SET used_bytes = used_bytes + ?1, last_usage_op = ?2, updated_at = ?3 WHERE id = ?4",
                params![bytes, last_op, format_db_time(Utc::now()), user_id],
            )?;
            if affected == 0 {
                return Err(StoreError::not_found());
            }

            let updated = get_user_conn(conn, user_id)?;
            if reset {
                enqueue_user_sync_conn(
                    conn,
                    user_id,
                    "syncQuota",
                    &traffic_reset_op_id(user_id, &updated.traffic_reset_cycle),
                )?;
                if let Ok(nodes) = node_ids_for_user_conn(conn, user_id) {
                    targets.extend(nodes);
                }
                return Ok(targets);
            }

            if updated.quota_bytes > 0 {
                let exhausted = updated.used_bytes >= updated.quota_bytes;
                let crossed_decile = ((prev_used as i128 * 10) / updated.quota_bytes as i128)
                    < ((updated.used_bytes as i128 * 10) / updated.quota_bytes as i128);
                if exhausted || crossed_decile {
                    let nodes = node_ids_for_user_conn(conn, user_id)?;
                    let other_nodes: Vec<String> = nodes
                        .into_iter()
                        .map(|n| n.trim().to_string())
                        .filter(|n| !n.is_empty() && n != node_uuid.trim())
                        .collect();
                    if !other_nodes.is_empty() {
                        for target_node in &other_nodes {
                            enqueue_sync_quota_conn(conn, target_node, "")?;
                        }
                        targets.extend(other_nodes);
                    }
                }
            }
            Ok(targets)
        })?;

        for target_node in push_targets {
            let _ = self.control.push_pending(&target_node);
        }
        Ok(())
    }

    pub fn sync_due_traffic_resets(&self, at: Option<DateTime<Utc>>) -> StoreResult<Vec<String>> {
        let at = at.unwrap_or_else(Utc::now);
        let users = self.store.list_monthly_reset_users()?;
        let mut ids = Vec::new();
        for user in users {
            let id = user.id;
            let applied = self.store.with_tx(|conn| {
                let ok = apply_user_traffic_reset_conn(conn, &id, at)?;
                if !ok {
                    return Ok(false);
                }
                let updated = get_user_conn(conn, &id)?;
                enqueue_user_sync_conn(
                    conn,
                    &id,
                    "syncQuota",
                    &traffic_reset_op_id(&id, &updated.traffic_reset_cycle),
                )?;
                Ok(true)
            })?;
            if applied {
                ids.push(id);
            }
        }
        Ok(ids)
    }

    pub fn snapshot_payload(&self, node_uuid: &str) -> StoreResult<String> {
        let snap = self.store.node_snapshot(node_uuid)?;
        serde_json::to_string(&snap).map_err(|e| StoreError::internal(e.to_string()))
    }
}

pub(crate) fn assign_conn(
    conn: &Connection,
    user_id: &str,
    plan_id: &str,
    operation_id: &str,
    at: DateTime<Utc>,
) -> StoreResult<Assignment> {
    let operation_id = ensure_op_id(operation_id);
    match find_assignment_by_op_conn(conn, &operation_id) {
        Ok(existing) => {
            enqueue_user_sync_conn(conn, &existing.user_id, "applyConfig", &operation_id)?;
            return Ok(existing);
        }
        Err(e) if e.is_not_found() => {}
        Err(e) => return Err(e),
    }
    let mut user = get_user_conn(conn, user_id)?;
    let plan = get_plan_conn(conn, plan_id)?;
    let ends = at + ChronoDuration::days(plan.duration_days as i64);
    let mut asg = Assignment {
        user_id: user.id.clone(),
        plan_id: plan.id.clone(),
        starts_at: at,
        ends_at: Some(ends),
        traffic_bytes: plan.traffic_bytes,
        rate_limit_bps: plan.rate_limit_bps,
        device_limit: plan.device_limit,
        operation_id: operation_id.clone(),
        ..Default::default()
    };
    let existing = list_assignments_conn(conn, &user.id)?;
    let was_disabled = user.status == USER_DISABLED;
    user.quota_bytes = plan.traffic_bytes;
    user.rate_limit_bps = plan.rate_limit_bps;
    user.device_limit = plan.device_limit;
    user.expires_at = Some(ends);
    if existing.is_empty() {
        user.used_bytes = 0;
    }
    if !was_disabled {
        user.status = USER_ACTIVE.to_string();
    }
    upsert_user_conn(conn, &mut user)?;
    save_assignment_conn(conn, &mut asg)?;
    match add_ledger_conn(
        conn,
        &user.id,
        "assign",
        &format!("{operation_id}-grant"),
        plan.traffic_bytes,
    ) {
        Ok(()) => {}
        Err(e) if e.is_conflict() => {}
        Err(e) => return Err(e),
    }
    enqueue_user_sync_conn(conn, &user.id, "applyConfig", &operation_id)?;
    Ok(asg)
}

pub(crate) fn unassign_conn(
    conn: &Connection,
    user_id: &str,
    operation_id: &str,
) -> StoreResult<()> {
    let user_id = user_id.trim();
    if user_id.is_empty() {
        return Err(StoreError::invalid("user required"));
    }
    let _ = get_user_conn(conn, user_id)?;
    let operation_id = ensure_op_id(operation_id);
    delete_assignments_conn(conn, user_id)?;
    conn.execute(
        "UPDATE nodemgt_node_users SET quota_bytes = 0, updated_at = ?1 WHERE id = ?2",
        params![format_db_time(Utc::now()), user_id],
    )?;
    enqueue_user_sync_conn(conn, user_id, "applyConfig", &operation_id)
}

fn ensure_op_id(operation_id: &str) -> String {
    let trimmed = operation_id.trim();
    if trimmed.is_empty() {
        uuid::Uuid::new_v4().to_string()
    } else {
        trimmed.to_string()
    }
}

fn traffic_reset_op_id(user_id: &str, cycle: &str) -> String {
    format!("traffic-reset:{user_id}:{cycle}")
}

pub(crate) fn enqueue_user_sync_conn(
    conn: &Connection,
    user_id: &str,
    kind: &str,
    operation_id: &str,
) -> StoreResult<()> {
    let nodes = node_ids_for_user_conn(conn, user_id)?;
    let operation_id = ensure_op_id(operation_id);
    for (i, node_uuid) in nodes.into_iter().enumerate() {
        if node_uuid.is_empty() {
            continue;
        }
        let op = if i > 0 {
            format!("{operation_id}-{node_uuid}")
        } else {
            operation_id.clone()
        };
        let payload = if kind == "revokeUser" {
            serde_json::to_string(&json!({"user_ids": [user_id]}))
                .map_err(|e| StoreError::internal(e.to_string()))?
        } else {
            let snap = node_snapshot_conn(conn, &node_uuid)?;
            serde_json::to_string(&snap).map_err(|e| StoreError::internal(e.to_string()))?
        };
        let mut cmd = ControlCommand {
            operation_id: op,
            node_uuid,
            kind: kind.to_string(),
            payload_json: payload,
            status: CMD_PENDING.to_string(),
            ..Default::default()
        };
        enqueue_command_conn(conn, &mut cmd)?;
    }
    Ok(())
}
