use std::collections::HashSet;
use std::time::Duration;

use chrono::{DateTime, Utc};
use rusqlite::{params, OptionalExtension};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::watch;

use crate::database::dbcore::format_db_time;
use crate::database::models::{McpLease, McpOperation};
use crate::protocol::v2;

use super::store::{scan_lease, scan_operation, LEASE_COLUMNS, OP_COLUMNS};
use super::{
    new_id, parse_target_uuids, McpService, DEFAULT_READ_BYTES, ERR_CONCURRENCY,
    ERR_IDEMPOTENCY_CONFLICT, MAX_OUTPUT_CACHE, MAX_READ_BYTES, OP_ACCEPTED, OP_CANCELLED,
    OP_CANCEL_REQUESTED, OP_EXPIRED, OP_FAILED, OP_RUNNING, OP_SUCCEEDED, OP_UNKNOWN,
};

impl McpService {
    pub(crate) fn wait_operation(&self, id: &str) -> watch::Receiver<bool> {
        let mut map = self.op_wait.lock().unwrap();
        if let Some(tx) = map.get(id) {
            return tx.subscribe();
        }
        let (tx, rx) = watch::channel(false);
        map.insert(id.to_string(), tx);
        rx
    }

    pub(crate) fn subscribe_operation(&self, id: &str) -> Option<watch::Receiver<bool>> {
        let map = self.op_wait.lock().unwrap();
        map.get(id).map(watch::Sender::subscribe)
    }

    pub(crate) fn signal_operation(&self, id: &str) {
        let tx = {
            let mut map = self.op_wait.lock().unwrap();
            map.remove(id)
        };
        if let Some(tx) = tx {
            let _ = tx.send(true);
        }
    }

    pub fn running_operation_count(&self, lease_id: &str) -> usize {
        let db_count: i64 = self
            .db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM mcp_operations WHERE lease_id = ?1 AND state IN (?2, ?3, ?4)",
                    params![lease_id, OP_ACCEPTED, OP_RUNNING, OP_CANCEL_REQUESTED],
                    |r| r.get(0),
                )
            })
            .unwrap_or(0);
        let term_count = self.remote_sessions.count_mcp_lease_sessions(lease_id);
        (db_count.max(0) as usize) + term_count
    }

    pub(crate) fn list_running_operations(&self) -> Result<Vec<McpOperation>, String> {
        self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {OP_COLUMNS} FROM mcp_operations
                 WHERE state IN (?1, ?2, ?3) AND finished_at IS NULL"
            ))?;
            let rows = stmt.query_map(
                params![OP_ACCEPTED, OP_RUNNING, OP_CANCEL_REQUESTED],
                scan_operation,
            )?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    pub(crate) fn create_operation(
        &self,
        lease: &McpLease,
        agent_uuid: &str,
        tool: &str,
        idempotency_key: &str,
        digest: &str,
        deadline: DateTime<Utc>,
    ) -> Result<(McpOperation, bool), String> {
        self.reserve_operation(lease, agent_uuid, tool, idempotency_key, digest, deadline, true)
    }

    pub(crate) fn remember_idempotent_operation(
        &self,
        lease: &McpLease,
        agent_uuid: &str,
        tool: &str,
        idempotency_key: &str,
        digest: &str,
        deadline: DateTime<Utc>,
    ) -> Result<(McpOperation, bool), String> {
        self.reserve_operation(lease, agent_uuid, tool, idempotency_key, digest, deadline, false)
    }

    #[allow(clippy::too_many_arguments)]
    fn reserve_operation(
        &self,
        lease: &McpLease,
        agent_uuid: &str,
        tool: &str,
        idempotency_key: &str,
        digest: &str,
        deadline: DateTime<Utc>,
        occupy_slot: bool,
    ) -> Result<(McpOperation, bool), String> {
        let _guard = self.create_op_mu.lock().unwrap();
        let now = Utc::now();

        if !idempotency_key.is_empty() {
            if let Some(existing) = self.find_operation_by_idempotency(&lease.id, idempotency_key)? {
                if existing.request_digest != digest {
                    return Err(ERR_IDEMPOTENCY_CONFLICT.to_string());
                }
                return Ok((existing, true));
            }
        }

        if occupy_slot && self.running_operation_count(&lease.id) >= lease.max_concurrency.max(0) as usize {
            return Err(ERR_CONCURRENCY.to_string());
        }

        let op = McpOperation {
            id: new_id("op_"),
            lease_id: lease.id.clone(),
            agent_uuid: agent_uuid.to_string(),
            tool_name: tool.to_string(),
            client_request_id: String::new(),
            idempotency_key: idempotency_key.to_string(),
            request_digest: digest.to_string(),
            state: OP_ACCEPTED.to_string(),
            exit_code: 0,
            output: String::new(),
            truncated: false,
            deadline,
            started_at: None,
            finished_at: None,
            created_at: now,
        };

        let insert_res = self.db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO mcp_operations (
                    id, lease_id, agent_uuid, tool_name, client_request_id,
                    idempotency_key, request_digest, state, exit_code, output,
                    truncated, deadline, started_at, finished_at, created_at
                 ) VALUES (?1, ?2, ?3, ?4, '', ?5, ?6, ?7, 0, '', 0, ?8, NULL, NULL, ?9)",
                params![
                    op.id,
                    op.lease_id,
                    op.agent_uuid,
                    op.tool_name,
                    op.idempotency_key,
                    op.request_digest,
                    op.state,
                    format_db_time(op.deadline),
                    format_db_time(op.created_at),
                ],
            )?;
            Ok(())
        });

        if let Err(err) = insert_res {
            if !idempotency_key.is_empty() && is_unique_conflict(&err) {
                if let Ok(Some(existing)) =
                    self.find_operation_by_idempotency(&lease.id, idempotency_key)
                {
                    if existing.request_digest != digest {
                        return Err(ERR_IDEMPOTENCY_CONFLICT.to_string());
                    }
                    return Ok((existing, true));
                }
            }
            return Err(err);
        }

        let _ = self.wait_operation(&op.id);
        Ok((op, false))
    }

    fn find_operation_by_idempotency(
        &self,
        lease_id: &str,
        idempotency_key: &str,
    ) -> Result<Option<McpOperation>, String> {
        self.db.with_conn(|conn| {
            conn.query_row(
                &format!(
                    "SELECT {OP_COLUMNS} FROM mcp_operations
                     WHERE lease_id = ?1 AND idempotency_key = ?2 LIMIT 1"
                ),
                params![lease_id, idempotency_key],
                scan_operation,
            )
            .optional()
        })
    }

    pub fn complete_operation(
        &self,
        task_id: &str,
        agent_uuid: &str,
        params: &v2::TaskResultParams,
    ) -> bool {
        let task_id = task_id.trim();
        if task_id.is_empty() {
            return false;
        }
        let op = match self.db.with_conn(|conn| {
            conn.query_row(
                &format!("SELECT {OP_COLUMNS} FROM mcp_operations WHERE id = ?1 LIMIT 1"),
                params![task_id],
                scan_operation,
            )
            .optional()
        }) {
            Ok(Some(op)) => op,
            _ => return false,
        };
        if op.agent_uuid != agent_uuid {
            return false;
        }
        self.agent_hub.remove_v2_events_by_task_id(agent_uuid, task_id);

        if op.finished_at.is_some() && mcp_result_weak(params) {
            return true;
        }
        if op.finished_at.is_some() && !mcp_output_weak(&op.output) {
            return true;
        }

        let now = if params.finished_at == DateTime::UNIX_EPOCH {
            Utc::now()
        } else {
            params.finished_at
        };
        let state = classify_task_result(params);
        let (output, truncated) = cap_output(&params.result, MAX_OUTPUT_CACHE);
        let started = op.started_at.unwrap_or(now);

        let _ = self.db.with_conn(|conn| {
            conn.execute(
                "UPDATE mcp_operations
                 SET state = ?1, exit_code = ?2, output = ?3, truncated = ?4, started_at = ?5, finished_at = ?6
                 WHERE id = ?7",
                params![
                    state,
                    params.exit_code,
                    output,
                    i32::from(truncated || op.truncated),
                    format_db_time(started),
                    format_db_time(now),
                    op.id,
                ],
            )?;
            Ok(())
        });
        self.signal_operation(&op.id);
        true
    }

    pub(crate) fn mark_operation_running(&self, id: &str) {
        let now = format_db_time(Utc::now());
        let _ = self.db.with_conn(|conn| {
            conn.execute(
                "UPDATE mcp_operations SET state = ?1, started_at = ?2 WHERE id = ?3 AND state = ?4",
                params![OP_RUNNING, now, id, OP_ACCEPTED],
            )?;
            Ok(())
        });
    }

    pub(crate) fn expire_operation(&self, id: &str, message: &str) {
        let now = format_db_time(Utc::now());
        let _ = self.db.with_conn(|conn| {
            conn.execute(
                "UPDATE mcp_operations
                 SET state = ?1, output = ?2, exit_code = -1, finished_at = ?3
                 WHERE id = ?4 AND finished_at IS NULL",
                params![OP_EXPIRED, message, now, id],
            )?;
            Ok(())
        });
        self.signal_operation(id);
    }

    pub(crate) fn fail_operation(&self, id: &str, message: &str) {
        let now = format_db_time(Utc::now());
        let _ = self.db.with_conn(|conn| {
            conn.execute(
                "UPDATE mcp_operations
                 SET state = ?1, output = ?2, exit_code = -1, finished_at = ?3
                 WHERE id = ?4 AND finished_at IS NULL",
                params![OP_FAILED, message, now, id],
            )?;
            Ok(())
        });
        self.signal_operation(id);
    }

    pub(crate) fn load_operation(
        &self,
        lease_id: &str,
        operation_id: &str,
    ) -> Result<McpOperation, String> {
        self.db
            .with_conn(|conn| {
                conn.query_row(
                    &format!(
                        "SELECT {OP_COLUMNS} FROM mcp_operations WHERE id = ?1 AND lease_id = ?2 LIMIT 1"
                    ),
                    params![operation_id, lease_id],
                    scan_operation,
                )
                .optional()
            })?
            .ok_or_else(|| "operation not found".to_string())
    }

    pub(crate) async fn wait_if_unfinished(
        &self,
        lease_id: &str,
        op: McpOperation,
    ) -> McpOperation {
        if op.finished_at.is_some() {
            return op;
        }
        if let Some(mut rx) = self.subscribe_operation(&op.id) {
            if !*rx.borrow() {
                let _ = tokio::time::timeout(Duration::from_secs(25), rx.changed()).await;
            }
        }
        self.load_operation(lease_id, &op.id).unwrap_or(op)
    }

    fn reopen_retryable_operation(&self, id: &str) -> Result<bool, String> {
        let affected = self.db.with_conn(|conn| {
            conn.execute(
                "UPDATE mcp_operations
                 SET state = ?1, output = '', exit_code = 0, started_at = NULL, finished_at = NULL
                 WHERE id = ?2 AND finished_at IS NOT NULL AND state IN (?3, ?4)",
                params![OP_ACCEPTED, id, OP_FAILED, OP_EXPIRED],
            )
        })?;
        if affected != 1 {
            return Ok(false);
        }
        let _ = self.wait_operation(id);
        Ok(true)
    }

    fn claim_retryable_operation(
        &self,
        lease: &McpLease,
        op_id: &str,
        occupy_slot: bool,
    ) -> Result<bool, String> {
        let _guard = self.create_op_mu.lock().unwrap();
        if occupy_slot {
            let current = self
                .db
                .with_conn(|conn| {
                    conn.query_row(
                        &format!("SELECT {OP_COLUMNS} FROM mcp_operations WHERE id = ?1 LIMIT 1"),
                        params![op_id],
                        scan_operation,
                    )
                    .optional()
                })?
                .ok_or_else(|| "operation not found".to_string())?;
            if !operation_retryable(&current) {
                return Ok(false);
            }
            if self.running_operation_count(&lease.id) >= lease.max_concurrency.max(0) as usize {
                return Err(ERR_CONCURRENCY.to_string());
            }
        }
        self.reopen_retryable_operation(op_id)
    }

    pub(crate) async fn resolve_idempotent_reuse(
        &self,
        lease: &McpLease,
        op: McpOperation,
        occupy_slot: bool,
    ) -> Result<(McpOperation, bool), String> {
        let mut op = self.wait_if_unfinished(&lease.id, op).await;
        if operation_succeeded(&op) {
            return Ok((op, false));
        }
        if operation_retryable(&op) {
            let claimed = self.claim_retryable_operation(lease, &op.id, occupy_slot)?;
            if claimed {
                return Ok((op, true));
            }
            if let Ok(updated) = self.load_operation(&lease.id, &op.id) {
                op = updated;
            }
            op = self.wait_if_unfinished(&lease.id, op).await;
            if operation_succeeded(&op) || op.finished_at.is_none() {
                return Ok((op, false));
            }
        }
        if op.finished_at.is_none() {
            return Ok((op, false));
        }
        Err(finished_operation_error(&op))
    }

    pub(crate) fn cancel_lease_operations(&self, lease_id: &str) {
        self.stop_lease_operations(lease_id, true);
    }

    pub(crate) fn stop_lease_operations(&self, lease_id: &str, revoke: bool) {
        let ops: Vec<McpOperation> = self
            .db
            .with_conn(|conn| {
                let mut stmt = conn.prepare(&format!(
                    "SELECT {OP_COLUMNS} FROM mcp_operations
                     WHERE lease_id = ?1 AND state IN (?2, ?3, ?4)"
                ))?;
                let rows = stmt.query_map(
                    params![lease_id, OP_ACCEPTED, OP_RUNNING, OP_CANCEL_REQUESTED],
                    scan_operation,
                )?;
                let mut out = Vec::new();
                for r in rows {
                    out.push(r?);
                }
                Ok(out)
            })
            .unwrap_or_default();

        let now_str = format_db_time(Utc::now());
        let state = if revoke { OP_CANCEL_REQUESTED } else { OP_CANCELLED };
        let mut agents: HashSet<String> = HashSet::new();

        for op in ops {
            let _ = self.db.with_conn(|conn| {
                conn.execute(
                    "UPDATE mcp_operations SET state = ?1, finished_at = ?2 WHERE id = ?3",
                    params![state, now_str, op.id],
                )?;
                Ok(())
            });
            let params = v2::McpCancelParams {
                operation_id: op.id.clone(),
                lease_id: lease_id.to_string(),
            };
            let blocked = self.metrics.entity_writes_blocked(&op.agent_uuid);
            self.agent_hub.dispatch_v2_event(
                &op.agent_uuid,
                v2::METHOD_AGENT_MCP_CANCEL,
                serde_json::to_value(params).unwrap_or(Value::Null),
                blocked,
            );
            self.agent_hub
                .remove_v2_events_by_task_id(&op.agent_uuid, &op.id);
            agents.insert(op.agent_uuid);
            self.signal_operation(&op.id);
        }

        if revoke {
            if let Ok(used_nodes) = self.db.with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT DISTINCT agent_uuid FROM mcp_operations WHERE lease_id = ?1",
                )?;
                let rows = stmt.query_map(params![lease_id], |r| r.get::<_, String>(0))?;
                let mut out = Vec::new();
                for r in rows {
                    out.push(r?);
                }
                Ok(out)
            }) {
                for uuid in used_nodes {
                    if !uuid.is_empty() {
                        agents.insert(uuid);
                    }
                }
            }
            if let Ok(Some(lease)) = self.db.with_conn(|conn| {
                conn.query_row(
                    &format!("SELECT {LEASE_COLUMNS} FROM mcp_leases WHERE id = ?1 LIMIT 1"),
                    params![lease_id],
                    scan_lease,
                )
                .optional()
            }) {
                for uuid in parse_target_uuids(&lease.target_uuids) {
                    agents.insert(uuid);
                }
            }
            let revoke_val = serde_json::to_value(v2::McpRevokeParams {
                lease_id: lease_id.to_string(),
            })
            .unwrap_or(Value::Null);
            for uuid in agents {
                let blocked = self.metrics.entity_writes_blocked(&uuid);
                self.agent_hub.dispatch_v2_event(
                    &uuid,
                    v2::METHOD_AGENT_MCP_REVOKE,
                    revoke_val.clone(),
                    blocked,
                );
            }
        }
        self.remote_sessions.close_mcp_lease_sessions(lease_id);
    }
}

pub fn operation_succeeded(op: &McpOperation) -> bool {
    op.finished_at.is_some() && op.state == OP_SUCCEEDED
}

pub fn operation_retryable(op: &McpOperation) -> bool {
    op.finished_at.is_some() && (op.state == OP_FAILED || op.state == OP_EXPIRED)
}

pub fn finished_operation_error(op: &McpOperation) -> String {
    let trimmed = op.output.trim();
    if trimmed.is_empty() {
        op.state.clone()
    } else {
        trimmed.to_string()
    }
}

fn is_unique_conflict(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("unique constraint") || lower.contains("duplicate")
}

fn mcp_result_weak(params: &v2::TaskResultParams) -> bool {
    let status = params.status.trim().to_ascii_lowercase();
    let result = params.result.trim().to_ascii_lowercase();
    status == v2::TASK_RESULT_STATUS_INTERRUPTED
        || result == v2::DELIVERY_TIMEOUT_TASK_RESULT.to_ascii_lowercase()
        || result == v2::INTERRUPTED_TASK_RESULT_TEXT
}

fn mcp_output_weak(output: &str) -> bool {
    let result = output.trim().to_ascii_lowercase();
    result.is_empty()
        || result == v2::DELIVERY_TIMEOUT_TASK_RESULT.to_ascii_lowercase()
        || result == v2::INTERRUPTED_TASK_RESULT_TEXT
}

fn classify_task_result(params: &v2::TaskResultParams) -> &'static str {
    let status = params.status.trim().to_ascii_lowercase();
    let result = params.result.to_ascii_lowercase();
    if status == v2::TASK_RESULT_STATUS_INTERRUPTED || result.contains("unknown") {
        OP_UNKNOWN
    } else if result.contains("cancelled") {
        OP_CANCELLED
    } else if result.contains("expired") || result.contains("deadline") {
        OP_EXPIRED
    } else if params.exit_code == 0 {
        OP_SUCCEEDED
    } else {
        OP_FAILED
    }
}

fn cap_output(s: &str, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_string(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (s[..end].to_string(), true)
}

pub fn file_request_id(op_id: &str) -> String {
    let mut h = Sha256::new();
    h.update(op_id.as_bytes());
    let sum = h.finalize();
    hex::encode(&sum[..8])
}

pub fn output_slice(output: &str, cursor: i64, max_bytes: i64) -> (String, usize, bool) {
    let bytes = output.as_bytes();
    let cur = (cursor.max(0) as usize).min(bytes.len());
    let limit = if max_bytes <= 0 {
        DEFAULT_READ_BYTES
    } else {
        (max_bytes as usize).min(MAX_READ_BYTES)
    };
    let end = (cur + limit).min(bytes.len());
    let chunk = String::from_utf8_lossy(&bytes[cur..end]).into_owned();
    (chunk, end, end < bytes.len())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use chrono::{Duration as ChronoDuration, Utc};
    use tempfile::TempDir;

    use crate::database::dbcore::DbCore;
    use crate::database::models::McpLease;
    use crate::protocol::v2;
    use crate::web::state::AppState;

    #[tokio::test]
    async fn finished_op_wait_does_not_leak_op_wait() {
        let dir = TempDir::new().expect("tempdir");
        let db = Arc::new(DbCore::open(&dir.path().join("lite.db"), dir.path()).expect("db"));
        let state = AppState::initialize(db).expect("state");
        let now = Utc::now();
        let lease = McpLease {
            id: "lease_unit".to_string(),
            owner_user_uuid: "u1".to_string(),
            owner_login_session_hash: "h1".to_string(),
            oauth_client_id: "c1".to_string(),
            authorization_request_id: "ar1".to_string(),
            token_family_id: "fam1".to_string(),
            target_uuids: "[]".to_string(),
            all_nodes: true,
            mode: "full".to_string(),
            note: String::new(),
            max_concurrency: 4,
            status: "active".to_string(),
            policy_version: 1,
            long_term: false,
            revocation_reason: String::new(),
            created_at: now,
            expires_at: now + ChronoDuration::minutes(30),
            revoked_at: None,
        };

        let (op, reused) = state
            .mcp
            .create_operation(
                &lease,
                "agent-1",
                "file.mkdir",
                "idem-unit-1",
                "digest-1",
                now + ChronoDuration::seconds(30),
            )
            .expect("create op");
        assert!(!reused);
        assert_eq!(state.mcp.op_wait.lock().unwrap().len(), 1);
        assert!(state.mcp.subscribe_operation(&op.id).is_some());

        assert!(state.mcp.complete_operation(
            &op.id,
            "agent-1",
            &v2::TaskResultParams {
                task_id: op.id.clone(),
                result: "{\"ok\":true}".to_string(),
                exit_code: 0,
                finished_at: now,
                status: "finished".to_string(),
            },
        ));
        assert!(state.mcp.op_wait.lock().unwrap().is_empty());

        // Replaying the finished operation must not re-insert into op_wait
        let (replayed, reused2) = state
            .mcp
            .create_operation(
                &lease,
                "agent-1",
                "file.mkdir",
                "idem-unit-1",
                "digest-1",
                now + ChronoDuration::seconds(30),
            )
            .expect("replay op");
        assert!(reused2);
        assert!(replayed.finished_at.is_some());
        let done = state.mcp.wait_if_unfinished(&lease.id, replayed).await;
        assert!(done.finished_at.is_some());
        assert!(state.mcp.subscribe_operation(&op.id).is_none());
        assert!(state.mcp.op_wait.lock().unwrap().is_empty());

        // Even if caller passes a stale unfinished snapshot after signal_operation,
        // wait_if_unfinished must not leak a new entry into op_wait.
        let stale_done = state.mcp.wait_if_unfinished(&lease.id, op).await;
        assert!(stale_done.finished_at.is_some());
        assert!(state.mcp.op_wait.lock().unwrap().is_empty());
    }
}
