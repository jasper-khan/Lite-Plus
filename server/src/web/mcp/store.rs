use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rusqlite::{params, Connection, OptionalExtension, Row};

use crate::database::accounts::{session_lookup_key, AccountError};
use crate::database::dbcore::{format_db_time, parse_db_time, parse_db_time_opt};
use crate::database::models::{
    Client, McpAuthorizationRequest, McpClient, McpLease, McpOperation, McpToken,
};
use crate::protocol::v2;

use super::{
    encode_target_uuids, new_id, parse_target_uuids, McpService, ADMIN_HISTORY_RETENTION_SECS,
    ADMIN_OUTPUT_PREVIEW_MAX, ERR_LEASE_INACTIVE, KIND_ACCESS, KIND_CODE, KIND_REFRESH, MODE_FULL,
    OPERATION_OUTPUT_RETENTION_SECS, OUTPUT_COMPACT_MIN_INTERVAL_SECS, POLICY_VERSION,
    REASON_CODE_UNREDEEMED, REASON_LOGIN_REVOKED, REASON_RESTART, REASON_REVOKED,
    REASON_USER_SECURITY, STATUS_ACTIVE, STATUS_DENIED, STATUS_EXPIRED, STATUS_REVOKED,
};

pub(crate) const LEASE_COLUMNS: &str = "id, owner_user_uuid, owner_login_session_hash, o_auth_client_id, \
    authorization_request_id, token_family_id, target_uuids, all_nodes, mode, note, max_concurrency, \
    status, policy_version, COALESCE(long_term, 0), revocation_reason, created_at, expires_at, revoked_at";

pub(crate) const TOKEN_COLUMNS: &str = "hash, kind, family_id, lease_id, client_id, redirect_uri, \
    code_challenge, code_challenge_method, resource, COALESCE(used, 0), expires_at, created_at";

pub(crate) const AUTH_REQ_COLUMNS: &str = "id, client_id, redirect_uri, state, code_challenge, \
    code_challenge_method, resource, scope, owner_user_uuid, status, created_at, expires_at";

pub(crate) const OP_COLUMNS: &str = "id, lease_id, agent_uuid, tool_name, client_request_id, \
    idempotency_key, request_digest, state, exit_code, output, COALESCE(truncated, 0), deadline, \
    started_at, finished_at, created_at";

pub(crate) fn scan_lease(r: &Row<'_>) -> rusqlite::Result<McpLease> {
    Ok(McpLease {
        id: r.get(0)?,
        owner_user_uuid: r.get(1)?,
        owner_login_session_hash: r.get(2)?,
        oauth_client_id: r.get(3)?,
        authorization_request_id: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        token_family_id: r.get(5)?,
        target_uuids: r.get(6)?,
        all_nodes: r.get::<_, i64>(7)? != 0,
        mode: r.get::<_, Option<String>>(8)?.unwrap_or_else(|| MODE_FULL.to_string()),
        note: r.get::<_, Option<String>>(9)?.unwrap_or_default(),
        max_concurrency: r.get::<_, i32>(10)?,
        status: r.get(11)?,
        policy_version: r.get::<_, i32>(12)?,
        long_term: r.get::<_, i64>(13)? != 0,
        revocation_reason: r.get::<_, Option<String>>(14)?.unwrap_or_default(),
        created_at: parse_db_time(r.get(15)?),
        expires_at: parse_db_time(r.get(16)?),
        revoked_at: parse_db_time_opt(r.get(17)?),
    })
}

pub(crate) fn scan_token(r: &Row<'_>) -> rusqlite::Result<McpToken> {
    Ok(McpToken {
        hash: r.get(0)?,
        kind: r.get(1)?,
        family_id: r.get(2)?,
        lease_id: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        client_id: r.get(4)?,
        redirect_uri: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
        code_challenge: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
        code_challenge_method: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
        resource: r.get::<_, Option<String>>(8)?.unwrap_or_default(),
        used: r.get::<_, i64>(9)? != 0,
        expires_at: parse_db_time(r.get(10)?),
        created_at: parse_db_time(r.get(11)?),
    })
}

pub(crate) fn scan_auth_request(r: &Row<'_>) -> rusqlite::Result<McpAuthorizationRequest> {
    Ok(McpAuthorizationRequest {
        id: r.get(0)?,
        client_id: r.get(1)?,
        redirect_uri: r.get(2)?,
        state: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        code_challenge: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        code_challenge_method: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
        resource: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
        scope: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
        owner_user_uuid: r.get::<_, Option<String>>(8)?.unwrap_or_default(),
        status: r.get(9)?,
        created_at: parse_db_time(r.get(10)?),
        expires_at: parse_db_time(r.get(11)?),
    })
}

pub(crate) fn scan_operation(r: &Row<'_>) -> rusqlite::Result<McpOperation> {
    Ok(McpOperation {
        id: r.get(0)?,
        lease_id: r.get(1)?,
        agent_uuid: r.get(2)?,
        tool_name: r.get(3)?,
        client_request_id: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        idempotency_key: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
        request_digest: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
        state: r.get(7)?,
        exit_code: r.get::<_, Option<i32>>(8)?.unwrap_or(0),
        output: r.get::<_, Option<String>>(9)?.unwrap_or_default(),
        truncated: r.get::<_, i64>(10)? != 0,
        deadline: parse_db_time(r.get(11)?),
        started_at: parse_db_time_opt(r.get(12)?),
        finished_at: parse_db_time_opt(r.get(13)?),
        created_at: parse_db_time(r.get(14)?),
    })
}

pub fn lease_live(lease: &McpLease, now: DateTime<Utc>) -> bool {
    if lease.status != STATUS_ACTIVE || lease.revoked_at.is_some() {
        return false;
    }
    lease.expires_at > now
}

pub fn lease_contains_node(lease: &McpLease, uuid: &str) -> bool {
    let uuid = uuid.trim();
    if uuid.is_empty() {
        return false;
    }
    if lease.all_nodes {
        return true;
    }
    parse_target_uuids(&lease.target_uuids)
        .iter()
        .any(|item| item == uuid)
}

pub fn agent_supports_mcp(client: &Client) -> bool {
    client.remote_control_enabled
        && client.mcp_full
        && client.mcp_full_version >= v2::MCP_FULL_VERSION
}

pub fn admin_history_cutoff(now: DateTime<Utc>) -> DateTime<Utc> {
    now - ChronoDuration::seconds(ADMIN_HISTORY_RETENTION_SECS)
}

impl McpService {
    pub fn invalidate_active_leases(&self) -> Result<(), String> {
        let norm_err = self.normalize_long_term_flags();
        let rev_err = self.revoke_active_leases("", "", REASON_RESTART);
        match (norm_err, rev_err) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(a), Ok(())) => Err(a),
            (Ok(()), Err(b)) => Err(b),
            (Err(a), Err(b)) => Err(format!("{a}; {b}")),
        }
    }

    pub fn normalize_long_term_flags(&self) -> Result<(), String> {
        self.db.with_conn(|conn| {
            conn.execute(
                "UPDATE mcp_leases SET long_term = 0 WHERE long_term IS NULL",
                [],
            )?;
            Ok(())
        })
    }

    pub fn revoke_user(&self, user_uuid: &str) {
        let _ = self.revoke_active_leases(user_uuid, "", REASON_USER_SECURITY);
    }

    pub fn revoke_login_leases(&self, login_session: &str) {
        let hash = session_lookup_key(login_session);
        let _ = self.revoke_active_leases("", &hash, REASON_LOGIN_REVOKED);
    }

    pub fn revoke_all_active(&self, reason: &str) -> Result<(), String> {
        let reason = if reason.is_empty() {
            REASON_REVOKED
        } else {
            reason
        };
        self.revoke_active_leases("", "", reason)
    }

    pub(crate) fn revoke_active_leases(
        &self,
        user_uuid: &str,
        login_hash: &str,
        reason: &str,
    ) -> Result<(), String> {
        let now = Utc::now();
        let now_str = format_db_time(now);
        let preserve_long_term = reason == REASON_RESTART || reason == REASON_LOGIN_REVOKED;

        let leases: Vec<McpLease> = self.db.with_conn(|conn| {
            let mut sql = format!(
                "SELECT {LEASE_COLUMNS} FROM mcp_leases WHERE status = ?1 AND revoked_at IS NULL"
            );
            let mut args: Vec<rusqlite::types::Value> = vec![STATUS_ACTIVE.to_string().into()];
            if preserve_long_term {
                sql.push_str(" AND COALESCE(long_term, 0) = 0");
            }
            if !user_uuid.is_empty() {
                args.push(user_uuid.to_string().into());
                sql.push_str(&format!(" AND owner_user_uuid = ?{}", args.len()));
            }
            if !login_hash.is_empty() {
                args.push(login_hash.to_string().into());
                sql.push_str(&format!(" AND owner_login_session_hash = ?{}", args.len()));
            }
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(args.iter()), scan_lease)?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })?;

        if leases.is_empty() {
            return Ok(());
        }

        let mut ids = Vec::with_capacity(leases.len());
        let mut families = Vec::with_capacity(leases.len());
        for lease in &leases {
            ids.push(lease.id.clone());
            families.push(lease.token_family_id.clone());
            self.remote_sessions.close_mcp_lease_sessions(&lease.id);
            self.cancel_lease_operations(&lease.id);
        }

        self.db.with_conn_mut(|conn| {
            let tx = conn.transaction()?;
            for id in &ids {
                tx.execute(
                    "UPDATE mcp_leases SET status = ?1, revoked_at = ?2, revocation_reason = ?3 WHERE id = ?4",
                    params![STATUS_REVOKED, now_str, reason, id],
                )?;
            }
            compact_lease_operation_outputs_conn(&tx, &ids)?;
            for fam in &families {
                tx.execute(
                    "UPDATE mcp_tokens SET used = 1, expires_at = ?1 WHERE family_id = ?2",
                    params![now_str, fam],
                )?;
            }
            tx.commit()
        })
    }

    pub fn revoke_family(&self, family_id: &str, reason: &str) -> Result<(), String> {
        let now = Utc::now();
        let now_str = format_db_time(now);
        let lease: Option<McpLease> = self.db.with_conn(|conn| {
            conn.query_row(
                &format!("SELECT {LEASE_COLUMNS} FROM mcp_leases WHERE token_family_id = ?1 LIMIT 1"),
                params![family_id],
                scan_lease,
            )
            .optional()
        })?;
        if let Some(lease) = lease {
            let _ = self.db.with_conn(|conn| {
                conn.execute(
                    "UPDATE mcp_leases SET status = ?1, revoked_at = ?2, revocation_reason = ?3 WHERE id = ?4",
                    params![STATUS_REVOKED, now_str, reason, lease.id],
                )?;
                Ok(())
            });
            self.cancel_lease_operations(&lease.id);
            self.remote_sessions.close_mcp_lease_sessions(&lease.id);
            let _ = self.db.with_conn(|conn| {
                compact_lease_operation_outputs_conn(conn, std::slice::from_ref(&lease.id))
            });
        }
        self.db.with_conn(|conn| {
            conn.execute(
                "UPDATE mcp_tokens SET used = 1, expires_at = ?1 WHERE family_id = ?2",
                params![now_str, family_id],
            )?;
            Ok(())
        })
    }

    pub(crate) fn long_term_owner_exists(&self, uuid: &str) -> Result<bool, String> {
        let uuid = uuid.trim();
        if uuid.is_empty() {
            return Ok(false);
        }
        match self.accounts.get_user_by_uuid(uuid) {
            Ok(_) => Ok(true),
            Err(AccountError::NotFound(_)) => Ok(false),
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn load_live_lease(&self, id: &str, now: DateTime<Utc>) -> Result<McpLease, String> {
        let lease = self
            .db
            .with_conn(|conn| {
                conn.query_row(
                    &format!("SELECT {LEASE_COLUMNS} FROM mcp_leases WHERE id = ?1 LIMIT 1"),
                    params![id],
                    scan_lease,
                )
                .optional()
            })?
            .ok_or_else(|| ERR_LEASE_INACTIVE.to_string())?;

        if !lease_live(&lease, now) {
            if lease.status == STATUS_ACTIVE && lease.expires_at <= now {
                let _ = self.db.with_conn(|conn| {
                    conn.execute(
                        "UPDATE mcp_leases SET status = ?1, revocation_reason = ?1 WHERE id = ?2",
                        params![STATUS_EXPIRED, lease.id],
                    )?;
                    compact_lease_operation_outputs_conn(conn, std::slice::from_ref(&lease.id))
                });
            }
            return Err(ERR_LEASE_INACTIVE.to_string());
        }

        if lease.long_term {
            let exists = self.long_term_owner_exists(&lease.owner_user_uuid)?;
            if !exists {
                let _ = self.revoke_active_leases(&lease.owner_user_uuid, "", REASON_USER_SECURITY);
                return Err(ERR_LEASE_INACTIVE.to_string());
            }
        } else if !self
            .accounts
            .session_still_valid(&lease.owner_user_uuid, &lease.owner_login_session_hash)
        {
            let _ = self.revoke_active_leases(
                &lease.owner_user_uuid,
                &lease.owner_login_session_hash,
                REASON_LOGIN_REVOKED,
            );
            return Err(ERR_LEASE_INACTIVE.to_string());
        }
        Ok(lease)
    }

    pub fn count_active_leases(&self, user_uuid: &str) -> Result<(usize, usize), String> {
        let now = Utc::now();
        let leases = self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {LEASE_COLUMNS} FROM mcp_leases WHERE status = ?1 AND revoked_at IS NULL"
            ))?;
            let rows = stmt.query_map(params![STATUS_ACTIVE], scan_lease)?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })?;
        let mut global = 0usize;
        let mut user = 0usize;
        for lease in leases {
            if lease.expires_at > now {
                global += 1;
                if lease.owner_user_uuid == user_uuid {
                    user += 1;
                }
            }
        }
        Ok((global, user))
    }

    pub fn save_client(&self, client: &McpClient) -> Result<(), String> {
        self.db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO mcp_clients (client_id, client_name, redirect_uris, token_endpoint_auth_method, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(client_id) DO UPDATE SET
                   client_name = excluded.client_name,
                   redirect_uris = excluded.redirect_uris,
                   token_endpoint_auth_method = excluded.token_endpoint_auth_method,
                   created_at = excluded.created_at",
                params![
                    client.client_id,
                    client.client_name,
                    client.redirect_uris,
                    client.token_endpoint_auth_method,
                    format_db_time(client.created_at),
                ],
            )?;
            Ok(())
        })
    }

    pub fn load_client(&self, id: &str) -> Result<Option<McpClient>, String> {
        self.db.with_conn(|conn| {
            conn.query_row(
                "SELECT client_id, client_name, redirect_uris, token_endpoint_auth_method, created_at
                 FROM mcp_clients WHERE client_id = ?1 LIMIT 1",
                params![id],
                |r| {
                    Ok(McpClient {
                        client_id: r.get(0)?,
                        client_name: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                        redirect_uris: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                        token_endpoint_auth_method: r
                            .get::<_, Option<String>>(3)?
                            .unwrap_or_else(|| "none".to_string()),
                        created_at: parse_db_time(r.get(4)?),
                    })
                },
            )
            .optional()
        })
    }

    pub fn load_auth_request(&self, id: &str) -> Result<Option<McpAuthorizationRequest>, String> {
        self.db.with_conn(|conn| {
            conn.query_row(
                &format!("SELECT {AUTH_REQ_COLUMNS} FROM mcp_authorization_requests WHERE id = ?1 LIMIT 1"),
                params![id],
                scan_auth_request,
            )
            .optional()
        })
    }

    pub fn expire_unredeemed_approvals(&self, now: DateTime<Utc>) -> Result<(), String> {
        self.db.with_conn_mut(|conn| {
            let tx = conn.transaction()?;
            let mut stmt = tx.prepare(&format!(
                "SELECT {LEASE_COLUMNS} FROM mcp_leases WHERE status = ?1 AND revoked_at IS NULL"
            ))?;
            let leases: Vec<McpLease> = stmt
                .query_map(params![STATUS_ACTIVE], scan_lease)?
                .collect::<Result<Vec<_>, _>>()?;
            drop(stmt);

            for lease in leases {
                if lease.expires_at <= now {
                    continue;
                }
                // Check if any bound code row has expired
                let mut code_stmt = tx.prepare(
                    "SELECT expires_at FROM mcp_tokens
                     WHERE family_id = ?1 AND lease_id = ?2 AND client_id = ?3 AND kind = ?4",
                )?;
                let has_expired_code = code_stmt
                    .query_map(
                        params![
                            lease.token_family_id,
                            lease.id,
                            lease.oauth_client_id,
                            KIND_CODE
                        ],
                        |r| Ok(parse_db_time(r.get(0)?)),
                    )?
                    .filter_map(Result::ok)
                    .any(|exp| exp <= now);
                drop(code_stmt);
                if !has_expired_code {
                    continue;
                }
                let issued_count: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM mcp_tokens
                     WHERE (family_id = ?1 OR lease_id = ?2) AND kind IN (?3, ?4)",
                    params![lease.token_family_id, lease.id, KIND_ACCESS, KIND_REFRESH],
                    |r| r.get(0),
                )?;
                if issued_count > 0 {
                    continue;
                }
                let op_count: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM mcp_operations WHERE lease_id = ?1",
                    params![lease.id],
                    |r| r.get(0),
                )?;
                if op_count > 0 {
                    continue;
                }
                tx.execute(
                    "UPDATE mcp_leases SET status = ?1, revocation_reason = ?2 WHERE id = ?3",
                    params![STATUS_EXPIRED, REASON_CODE_UNREDEEMED, lease.id],
                )?;
            }
            tx.commit()
        })
    }

    pub fn purge_inactive_history(&self, now: DateTime<Utc>) -> Result<usize, String> {
        self.expire_unredeemed_approvals(now)?;
        let leases = self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(&format!("SELECT {LEASE_COLUMNS} FROM mcp_leases"))?;
            let rows = stmt.query_map([], scan_lease)?;
            let mut out = Vec::new();
            for r in rows {
                let l = r?;
                if !lease_live(&l, now) {
                    out.push(l);
                }
            }
            Ok(out)
        })?;
        let mut ids = Vec::with_capacity(leases.len());
        let mut families = Vec::with_capacity(leases.len());
        for lease in leases {
            self.remote_sessions.close_mcp_lease_sessions(&lease.id);
            ids.push(lease.id);
            families.push(lease.token_family_id);
        }
        self.db.with_conn_mut(|conn| {
            let tx = conn.transaction()?;
            for id in &ids {
                tx.execute("DELETE FROM mcp_operations WHERE lease_id = ?1", params![id])?;
                tx.execute("DELETE FROM mcp_tokens WHERE lease_id = ?1", params![id])?;
                tx.execute("DELETE FROM mcp_leases WHERE id = ?1", params![id])?;
            }
            for fam in &families {
                tx.execute("DELETE FROM mcp_tokens WHERE family_id = ?1", params![fam])?;
            }
            tx.execute(
                "DELETE FROM mcp_authorization_requests WHERE status = ?1",
                params![STATUS_DENIED],
            )?;
            compact_stale_operation_outputs_conn(&tx, now)?;
            tx.commit()
        })?;
        Ok(ids.len())
    }

    pub fn record_denied_authorization(
        &self,
        req: &McpAuthorizationRequest,
        owner_uuid: &str,
        login_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<McpLease, String> {
        let lease = McpLease {
            id: new_id("ls_"),
            owner_user_uuid: owner_uuid.to_string(),
            owner_login_session_hash: login_hash.to_string(),
            oauth_client_id: req.client_id.clone(),
            authorization_request_id: req.id.clone(),
            token_family_id: new_id("tf_"),
            target_uuids: encode_target_uuids(&[]),
            all_nodes: false,
            mode: MODE_FULL.to_string(),
            note: String::new(),
            max_concurrency: 0,
            status: STATUS_DENIED.to_string(),
            policy_version: POLICY_VERSION,
            long_term: false,
            revocation_reason: STATUS_DENIED.to_string(),
            created_at: now,
            expires_at: now,
            revoked_at: None,
        };
        let now_str = format_db_time(now);
        self.db.with_conn_mut(|conn| {
            let tx = conn.transaction()?;
            tx.execute(
                "INSERT INTO mcp_leases (
                    id, owner_user_uuid, owner_login_session_hash, o_auth_client_id,
                    authorization_request_id, token_family_id, target_uuids, all_nodes,
                    mode, note, max_concurrency, status, policy_version, long_term,
                    revocation_reason, created_at, expires_at, revoked_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, '', 0, ?9, ?10, 0, ?9, ?11, ?11, NULL)",
                params![
                    lease.id,
                    lease.owner_user_uuid,
                    lease.owner_login_session_hash,
                    lease.oauth_client_id,
                    lease.authorization_request_id,
                    lease.token_family_id,
                    lease.target_uuids,
                    lease.mode,
                    STATUS_DENIED,
                    POLICY_VERSION,
                    now_str,
                ],
            )?;
            tx.execute(
                "UPDATE mcp_authorization_requests SET status = ?1, owner_user_uuid = ?2 WHERE id = ?3",
                params![STATUS_DENIED, owner_uuid, req.id],
            )?;
            tx.commit()
        })?;
        Ok(lease)
    }

    pub fn cleanup_history(&self) -> Result<(), String> {
        self.cleanup_history_at(Utc::now())
    }

    pub fn cleanup_history_at(&self, now: DateTime<Utc>) -> Result<(), String> {
        self.expire_unredeemed_approvals(now)?;
        let cutoff = admin_history_cutoff(now);
        let stale_client_cutoff = now - ChronoDuration::hours(24);

        let old_leases = self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(&format!("SELECT {LEASE_COLUMNS} FROM mcp_leases"))?;
            let rows = stmt.query_map([], scan_lease)?;
            let mut out = Vec::new();
            for r in rows {
                let l = r?;
                if l.created_at < cutoff && !lease_live(&l, now) {
                    out.push(l);
                }
            }
            Ok(out)
        })?;
        let mut ids = Vec::with_capacity(old_leases.len());
        let mut families = Vec::with_capacity(old_leases.len());
        for lease in old_leases {
            self.remote_sessions.close_mcp_lease_sessions(&lease.id);
            ids.push(lease.id);
            families.push(lease.token_family_id);
        }

        self.db.with_conn_mut(|conn| {
            let tx = conn.transaction()?;
            // Delete operations older than cutoff (parse in Rust for mixed-format safety)
            let old_op_ids: Vec<String> = {
                let mut stmt = tx.prepare("SELECT id, created_at FROM mcp_operations")?;
                let rows = stmt.query_map([], |r| {
                    Ok((r.get::<_, String>(0)?, parse_db_time(r.get(1)?)))
                })?;
                rows.filter_map(Result::ok)
                    .filter(|(_, ts)| *ts < cutoff)
                    .map(|(id, _)| id)
                    .collect()
            };
            for id in old_op_ids {
                tx.execute("DELETE FROM mcp_operations WHERE id = ?1", params![id])?;
            }

            let old_req_ids: Vec<String> = {
                let mut stmt = tx.prepare("SELECT id, created_at FROM mcp_authorization_requests")?;
                let rows = stmt.query_map([], |r| {
                    Ok((r.get::<_, String>(0)?, parse_db_time(r.get(1)?)))
                })?;
                rows.filter_map(Result::ok)
                    .filter(|(_, ts)| *ts < cutoff)
                    .map(|(id, _)| id)
                    .collect()
            };
            for id in old_req_ids {
                tx.execute(
                    "DELETE FROM mcp_authorization_requests WHERE id = ?1",
                    params![id],
                )?;
            }

            for id in &ids {
                tx.execute("DELETE FROM mcp_tokens WHERE lease_id = ?1", params![id])?;
                tx.execute("DELETE FROM mcp_leases WHERE id = ?1", params![id])?;
            }
            for fam in &families {
                tx.execute("DELETE FROM mcp_tokens WHERE family_id = ?1", params![fam])?;
            }

            let old_tok_hashes: Vec<String> = {
                let mut stmt =
                    tx.prepare("SELECT hash, COALESCE(used, 0), expires_at, created_at FROM mcp_tokens")?;
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)? != 0,
                        parse_db_time(r.get(2)?),
                        parse_db_time(r.get(3)?),
                    ))
                })?;
                rows.filter_map(Result::ok)
                    .filter(|(_, used, exp, created)| *created < cutoff && (*used || *exp <= now))
                    .map(|(h, _, _, _)| h)
                    .collect()
            };
            for h in old_tok_hashes {
                tx.execute("DELETE FROM mcp_tokens WHERE hash = ?1", params![h])?;
            }

            compact_stale_operation_outputs_conn(&tx, now)?;
            prune_unused_mcp_clients_conn(&tx, stale_client_cutoff)?;
            tx.commit()
        })
    }

    pub fn prune_unused_mcp_clients(&self, now: DateTime<Utc>) -> Result<(), String> {
        let stale = now - ChronoDuration::hours(24);
        self.db.with_conn(|conn| prune_unused_mcp_clients_conn(conn, stale))
    }

    pub fn unused_mcp_client_count(&self) -> i64 {
        self.db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM mcp_clients
                     WHERE NOT EXISTS (SELECT 1 FROM mcp_leases WHERE mcp_leases.o_auth_client_id = mcp_clients.client_id)
                       AND NOT EXISTS (SELECT 1 FROM mcp_tokens WHERE mcp_tokens.client_id = mcp_clients.client_id)",
                    [],
                    |r| r.get(0),
                )
            })
            .unwrap_or(0)
    }

    pub fn maybe_compact_operation_outputs(&self) {
        let mut guard = self.last_output_compact.lock().unwrap();
        let now = Utc::now();
        if let Some(last) = *guard {
            if now - last < ChronoDuration::seconds(OUTPUT_COMPACT_MIN_INTERVAL_SECS) {
                return;
            }
        }
        if self
            .db
            .with_conn(|conn| compact_stale_operation_outputs_conn(conn, now))
            .is_ok()
        {
            *guard = Some(now);
        }
    }

    pub fn visible_admin_leases(&self, now: DateTime<Utc>) -> Result<Vec<McpLease>, String> {
        let cutoff = admin_history_cutoff(now);
        let mut leases = self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(&format!("SELECT {LEASE_COLUMNS} FROM mcp_leases"))?;
            let rows = stmt.query_map([], scan_lease)?;
            let mut out = Vec::new();
            for r in rows {
                let l = r?;
                if l.created_at >= cutoff || lease_live(&l, now) {
                    out.push(l);
                }
            }
            Ok(out)
        })?;
        leases.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(leases)
    }

    pub fn save_lease_policy(&self, lease: &McpLease, now: DateTime<Utc>) -> Result<(), String> {
        let mut logic_err: Option<String> = None;
        self.db.with_conn_mut(|conn| {
            let tx = conn.transaction()?;
            let current: Option<McpLease> = tx
                .query_row(
                    &format!("SELECT {LEASE_COLUMNS} FROM mcp_leases WHERE id = ?1 LIMIT 1"),
                    params![lease.id],
                    scan_lease,
                )
                .optional()?;
            let Some(cur) = current else {
                logic_err = Some(ERR_LEASE_INACTIVE.to_string());
                return Ok(());
            };
            if cur.owner_user_uuid != lease.owner_user_uuid || !lease_live(&cur, now) {
                logic_err = Some(ERR_LEASE_INACTIVE.to_string());
                return Ok(());
            }
            let expires_str = format_db_time(lease.expires_at);
            let affected = tx.execute(
                "UPDATE mcp_leases SET
                    target_uuids = ?1,
                    all_nodes = ?2,
                    long_term = ?3,
                    expires_at = ?4,
                    note = ?5,
                    owner_login_session_hash = ?6
                 WHERE id = ?7 AND owner_user_uuid = ?8 AND status = ?9 AND revoked_at IS NULL",
                params![
                    lease.target_uuids,
                    i32::from(lease.all_nodes),
                    i32::from(lease.long_term),
                    expires_str,
                    lease.note,
                    lease.owner_login_session_hash,
                    lease.id,
                    lease.owner_user_uuid,
                    STATUS_ACTIVE,
                ],
            )?;
            if affected != 1 {
                logic_err = Some(ERR_LEASE_INACTIVE.to_string());
                return Ok(());
            }
            // Extend/shorten usable refresh tokens with the lease, never resurrect expired/consumed ones.
            let live_refresh_hashes: Vec<String> = {
                let mut stmt = tx.prepare(
                    "SELECT hash, expires_at FROM mcp_tokens
                     WHERE lease_id = ?1 AND family_id = ?2 AND kind = ?3 AND COALESCE(used, 0) = 0",
                )?;
                let rows = stmt.query_map(
                    params![lease.id, lease.token_family_id, KIND_REFRESH],
                    |r| Ok((r.get::<_, String>(0)?, parse_db_time(r.get(1)?))),
                )?;
                rows.filter_map(Result::ok)
                    .filter(|(_, exp)| *exp > now)
                    .map(|(h, _)| h)
                    .collect()
            };
            for h in live_refresh_hashes {
                tx.execute(
                    "UPDATE mcp_tokens SET expires_at = ?1 WHERE hash = ?2",
                    params![expires_str, h],
                )?;
            }
            tx.commit()
        })?;
        if let Some(err) = logic_err {
            return Err(err);
        }
        Ok(())
    }

    pub fn insert_lease(&self, lease: &McpLease) -> Result<(), String> {
        self.db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO mcp_leases (
                    id, owner_user_uuid, owner_login_session_hash, o_auth_client_id,
                    authorization_request_id, token_family_id, target_uuids, all_nodes,
                    mode, note, max_concurrency, status, policy_version, long_term,
                    revocation_reason, created_at, expires_at, revoked_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
                params![
                    lease.id,
                    lease.owner_user_uuid,
                    lease.owner_login_session_hash,
                    lease.oauth_client_id,
                    lease.authorization_request_id,
                    lease.token_family_id,
                    lease.target_uuids,
                    i32::from(lease.all_nodes),
                    lease.mode,
                    lease.note,
                    lease.max_concurrency,
                    lease.status,
                    lease.policy_version,
                    i32::from(lease.long_term),
                    lease.revocation_reason,
                    format_db_time(lease.created_at),
                    format_db_time(lease.expires_at),
                    lease.revoked_at.map(format_db_time),
                ],
            )?;
            Ok(())
        })
    }

    pub fn get_lease_by_id(&self, id: &str) -> Result<Option<McpLease>, String> {
        self.db.with_conn(|conn| {
            conn.query_row(
                &format!("SELECT {LEASE_COLUMNS} FROM mcp_leases WHERE id = ?1 LIMIT 1"),
                params![id],
                scan_lease,
            )
            .optional()
        })
    }
}

fn prune_unused_mcp_clients_conn(conn: &Connection, stale: DateTime<Utc>) -> rusqlite::Result<()> {
    let candidates: Vec<(String, DateTime<Utc>)> = {
        let mut stmt = conn.prepare(
            "SELECT client_id, created_at FROM mcp_clients
             WHERE NOT EXISTS (SELECT 1 FROM mcp_leases WHERE mcp_leases.o_auth_client_id = mcp_clients.client_id)
               AND NOT EXISTS (SELECT 1 FROM mcp_tokens WHERE mcp_tokens.client_id = mcp_clients.client_id)",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, parse_db_time(r.get(1)?)))
        })?;
        rows.filter_map(Result::ok).collect()
    };
    for (cid, created) in candidates {
        if created < stale {
            conn.execute("DELETE FROM mcp_clients WHERE client_id = ?1", params![cid])?;
        }
    }
    Ok(())
}

fn compact_stale_operation_outputs_conn(
    conn: &Connection,
    now: DateTime<Utc>,
) -> rusqlite::Result<()> {
    let keep_full_after = now - ChronoDuration::seconds(OPERATION_OUTPUT_RETENTION_SECS);
    let active_leases: std::collections::HashSet<String> = {
        let mut stmt = conn.prepare(&format!(
            "SELECT {LEASE_COLUMNS} FROM mcp_leases WHERE status = ?1 AND revoked_at IS NULL"
        ))?;
        let rows = stmt.query_map(params![STATUS_ACTIVE], scan_lease)?;
        rows.filter_map(Result::ok)
            .filter(|l| l.expires_at > now)
            .map(|l| l.id)
            .collect()
    };
    let ops: Vec<(String, String, Option<DateTime<Utc>>)> = {
        let mut stmt = conn.prepare(
            "SELECT id, lease_id, finished_at FROM mcp_operations WHERE length(output) > ?1",
        )?;
        let rows = stmt.query_map(params![ADMIN_OUTPUT_PREVIEW_MAX as i64], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                parse_db_time_opt(r.get(2)?),
            ))
        })?;
        rows.filter_map(Result::ok).collect()
    };
    for (id, lease_id, finished_at) in ops {
        let inactive_lease = !active_leases.contains(&lease_id);
        let stale_finished = finished_at.map(|f| f <= keep_full_after).unwrap_or(false);
        if inactive_lease || stale_finished {
            conn.execute(
                "UPDATE mcp_operations
                 SET output = substr(output, 1, ?1),
                     truncated = CASE WHEN length(output) > ?1 THEN 1 ELSE truncated END
                 WHERE id = ?2",
                params![ADMIN_OUTPUT_PREVIEW_MAX as i64, id],
            )?;
        }
    }
    Ok(())
}

pub(crate) fn compact_lease_operation_outputs_conn(
    conn: &Connection,
    lease_ids: &[String],
) -> rusqlite::Result<()> {
    for id in lease_ids {
        conn.execute(
            "UPDATE mcp_operations
             SET output = substr(output, 1, ?1),
                 truncated = CASE WHEN length(output) > ?1 THEN 1 ELSE truncated END
             WHERE length(output) > ?1 AND lease_id = ?2",
            params![ADMIN_OUTPUT_PREVIEW_MAX as i64, id],
        )?;
    }
    Ok(())
}
