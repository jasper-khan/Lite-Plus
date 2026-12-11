use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Datelike, Duration as ChronoDuration, Utc};
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction};

use crate::database::auditlog::escape_like;
use crate::database::dbcore::{format_db_time, parse_db_time, parse_db_time_opt, DbCore};
use crate::database::models::{
    ClientProtectionConfig, ProtectionBan, ProtectionGroup, ProtectionGroupLeave,
    ProtectionGroupMember, ProtectionRevokeRow, ProtectionUpgradeOp,
};
use crate::protocol::v2;

pub const DELIVERY_PENDING: &str = "pending";
pub const DELIVERY_QUEUED: &str = "queued";
pub const DELIVERY_SENT: &str = "sent";
pub const DELIVERY_APPLIED: &str = "applied";
pub const DELIVERY_FAILED: &str = "failed";
pub const DELIVERY_UNSUPPORTED: &str = "unsupported";

pub const ERR_RECORD_NOT_FOUND: &str = "record not found";

const MAX_STORED_OBSERVE_HITS: usize = 20;
const MAX_STORED_ACTIVITY_BANS: i64 = 50;
const ACTIVITY_RETENTION_DAYS: i64 = 7;
const ACTIVITY_CLEANUP_BATCH: i64 = 5000;

const CONFIG_COLS: &str = "client, revision, enabled, runtime_wanted, whitelist_json, sources_json, policies_json, delivery_status, delivery_error, applied_revision, capability_json, capability_at, report_json, delivery_updated_at, created_at, updated_at";
const BAN_COLS: &str = "ban_id, event_id, ip, source_node, policy_id, reason_type, created_at, expires_at, group_id, status, revoked_revision";
const GROUP_COLS: &str = "id, name, enabled, revision, created_at, updated_at";
const MEMBER_COLS: &str = "id, group_id, client, applied_revision, delivery_status, delivery_error, updated_at";
const LEAVE_COLS: &str = "group_id, client, revision, delivery_status, delivery_error, delivery_updated_at, created_at";
const UPGRADE_COLS: &str = "id, client, phase, started_at, finished_at, result, error, request_id";

fn is_zero_time(dt: DateTime<Utc>) -> bool {
    (dt.timestamp() == 0 && dt.timestamp_subsec_nanos() == 0) || dt.year() <= 1
}

fn config_from_sql(r: &Row<'_>) -> rusqlite::Result<ClientProtectionConfig> {
    Ok(ClientProtectionConfig {
        client: r.get(0)?,
        revision: r.get::<_, i64>(1)?.max(0) as u64,
        enabled: r.get::<_, i64>(2)? != 0,
        runtime_wanted: r.get::<_, i64>(3)? != 0,
        whitelist_json: r
            .get::<_, Option<String>>(4)?
            .unwrap_or_else(|| "[]".to_string()),
        sources_json: r
            .get::<_, Option<String>>(5)?
            .unwrap_or_else(|| "[]".to_string()),
        policies_json: r
            .get::<_, Option<String>>(6)?
            .unwrap_or_else(|| "[]".to_string()),
        delivery_status: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
        delivery_error: r.get::<_, Option<String>>(8)?.unwrap_or_default(),
        applied_revision: r.get::<_, i64>(9)?.max(0) as u64,
        capability_json: r.get::<_, Option<String>>(10)?.unwrap_or_default(),
        capability_at: parse_db_time_opt(r.get::<_, Option<String>>(11)?),
        report_json: r.get::<_, Option<String>>(12)?.unwrap_or_default(),
        delivery_updated_at: parse_db_time_opt(r.get::<_, Option<String>>(13)?),
        created_at: parse_db_time(r.get::<_, Option<String>>(14)?),
        updated_at: parse_db_time(r.get::<_, Option<String>>(15)?),
    })
}

fn group_from_sql(r: &Row<'_>) -> rusqlite::Result<ProtectionGroup> {
    Ok(ProtectionGroup {
        id: r.get(0)?,
        name: r.get(1)?,
        enabled: r.get::<_, i64>(2)? != 0,
        revision: r.get::<_, i64>(3)?.max(0) as u64,
        created_at: parse_db_time(r.get::<_, Option<String>>(4)?),
        updated_at: parse_db_time(r.get::<_, Option<String>>(5)?),
    })
}

fn member_from_sql(r: &Row<'_>) -> rusqlite::Result<ProtectionGroupMember> {
    Ok(ProtectionGroupMember {
        id: r.get(0)?,
        group_id: r.get(1)?,
        client: r.get(2)?,
        applied_revision: r.get::<_, i64>(3)?.max(0) as u64,
        delivery_status: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        delivery_error: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
        updated_at: parse_db_time(r.get::<_, Option<String>>(6)?),
    })
}

fn leave_from_sql(r: &Row<'_>) -> rusqlite::Result<ProtectionGroupLeave> {
    Ok(ProtectionGroupLeave {
        group_id: r.get(0)?,
        client: r.get(1)?,
        revision: r.get::<_, i64>(2)?.max(0) as u64,
        delivery_status: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        delivery_error: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        delivery_updated_at: parse_db_time_opt(r.get::<_, Option<String>>(5)?),
        created_at: parse_db_time(r.get::<_, Option<String>>(6)?),
    })
}

fn ban_from_sql(r: &Row<'_>) -> rusqlite::Result<ProtectionBan> {
    Ok(ProtectionBan {
        ban_id: r.get(0)?,
        event_id: r.get(1)?,
        ip: r.get(2)?,
        source_node: r.get(3)?,
        policy_id: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        reason_type: r.get(5)?,
        created_at: parse_db_time(r.get::<_, Option<String>>(6)?),
        expires_at: parse_db_time(r.get::<_, Option<String>>(7)?),
        group_id: r.get::<_, Option<String>>(8)?.unwrap_or_default(),
        status: r
            .get::<_, Option<String>>(9)?
            .unwrap_or_else(|| v2::PROTECTION_BAN_ACTIVE.to_string()),
        revoked_revision: r.get::<_, i64>(10)?.max(0) as u64,
    })
}

fn revoke_from_sql(r: &Row<'_>) -> rusqlite::Result<ProtectionRevokeRow> {
    Ok(ProtectionRevokeRow {
        group_id: r.get(0)?,
        ip: r.get(1)?,
        revision: r.get::<_, i64>(2)?.max(0) as u64,
        reset_at: parse_db_time(r.get::<_, Option<String>>(3)?),
    })
}

fn upgrade_from_sql(r: &Row<'_>) -> rusqlite::Result<ProtectionUpgradeOp> {
    Ok(ProtectionUpgradeOp {
        id: r.get(0)?,
        client: r.get(1)?,
        phase: r.get(2)?,
        started_at: parse_db_time(r.get::<_, Option<String>>(3)?),
        finished_at: parse_db_time_opt(r.get::<_, Option<String>>(4)?),
        result: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
        error: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
        request_id: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
    })
}

fn marshal_json_array<T: serde::Serialize>(v: &[T]) -> String {
    match serde_json::to_string(v) {
        Ok(s) if s != "null" => s,
        _ => "[]".to_string(),
    }
}

pub fn get_config(db: &DbCore, uuid: &str) -> Result<Option<ClientProtectionConfig>, String> {
    let uuid = uuid.trim();
    if uuid.is_empty() {
        return Ok(None);
    }
    let sql = format!("SELECT {CONFIG_COLS} FROM client_protection_configs WHERE client = ?1");
    db.with_conn(|conn| {
        conn.query_row(&sql, params![uuid], config_from_sql)
            .optional()
    })
}

pub fn ensure_config(db: &DbCore, uuid: &str) -> Result<ClientProtectionConfig, String> {
    let uuid = uuid.trim();
    if let Some(existing) = get_config(db, uuid)? {
        return Ok(existing);
    }
    let now_str = format_db_time(Utc::now());
    db.with_conn(|conn| {
        conn.execute(
            "INSERT OR IGNORE INTO client_protection_configs (
                client, whitelist_json, sources_json, policies_json, created_at, updated_at
             ) VALUES (?1, '[]', '[]', '[]', ?2, ?2)",
            params![uuid, now_str],
        )?;
        Ok(())
    })?;
    get_config(db, uuid)?.ok_or_else(|| "failed to ensure protection config".to_string())
}

pub fn save_config(
    db: &DbCore,
    uuid: &str,
    cfg: &v2::ProtectionConfig,
) -> Result<ClientProtectionConfig, String> {
    let mut row = ensure_config(db, uuid)?;
    let now = Utc::now();
    row.revision += 1;
    row.enabled = cfg.enabled;
    row.runtime_wanted = cfg.runtime_enabled;
    row.whitelist_json = marshal_json_array(&cfg.whitelist);
    row.sources_json = marshal_json_array(&cfg.sources);
    row.policies_json = marshal_json_array(&cfg.policies);
    row.delivery_status = DELIVERY_PENDING.to_string();
    row.delivery_error.clear();
    row.updated_at = now;
    row.delivery_updated_at = Some(now);

    let now_str = format_db_time(now);
    let cap_at_str = row.capability_at.map(format_db_time);
    let created_str = format_db_time(row.created_at);

    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO client_protection_configs (
                client, revision, enabled, runtime_wanted, whitelist_json, sources_json, policies_json,
                delivery_status, delivery_error, applied_revision, capability_json, capability_at,
                report_json, delivery_updated_at, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
             ON CONFLICT(client) DO UPDATE SET
                revision = excluded.revision,
                enabled = excluded.enabled,
                runtime_wanted = excluded.runtime_wanted,
                whitelist_json = excluded.whitelist_json,
                sources_json = excluded.sources_json,
                policies_json = excluded.policies_json,
                delivery_status = excluded.delivery_status,
                delivery_error = excluded.delivery_error,
                applied_revision = excluded.applied_revision,
                capability_json = excluded.capability_json,
                capability_at = excluded.capability_at,
                report_json = excluded.report_json,
                delivery_updated_at = excluded.delivery_updated_at,
                updated_at = excluded.updated_at",
            params![
                row.client,
                row.revision as i64,
                i32::from(row.enabled),
                i32::from(row.runtime_wanted),
                row.whitelist_json,
                row.sources_json,
                row.policies_json,
                row.delivery_status,
                row.delivery_error,
                row.applied_revision as i64,
                row.capability_json,
                cap_at_str,
                row.report_json,
                now_str,
                created_str,
                now_str,
            ],
        )?;
        Ok(())
    })?;
    Ok(row)
}

pub fn config_from_row(row: Option<&ClientProtectionConfig>) -> v2::ProtectionConfig {
    let Some(row) = row else {
        return v2::ProtectionConfig::default();
    };
    let whitelist: Vec<String> = serde_json::from_str(&row.whitelist_json).unwrap_or_default();
    let sources: Vec<v2::ProtectionLogSource> =
        serde_json::from_str(&row.sources_json).unwrap_or_default();
    let policies: Vec<v2::ProtectionPolicy> =
        serde_json::from_str(&row.policies_json).unwrap_or_default();
    v2::ProtectionConfig {
        revision: row.revision,
        enabled: row.enabled,
        runtime_enabled: row.runtime_wanted,
        whitelist,
        sources,
        policies,
        counter_reset_at: HashMap::new(),
    }
}

pub fn mark_runtime_wanted(db: &DbCore, uuid: &str, wanted: bool) -> Result<(), String> {
    let uuid = uuid.trim();
    if uuid.is_empty() {
        return Ok(());
    }
    let _ = ensure_config(db, uuid);
    let now_str = format_db_time(Utc::now());
    db.with_conn(|conn| {
        conn.execute(
            "UPDATE client_protection_configs SET runtime_wanted = ?1, updated_at = ?2 WHERE client = ?3",
            params![i32::from(wanted), now_str, uuid],
        )?;
        Ok(())
    })
}

pub fn mark_delivery(
    db: &DbCore,
    uuid: &str,
    status: &str,
    msg: &str,
    applied: u64,
) -> Result<(), String> {
    let now_str = format_db_time(Utc::now());
    let msg = msg.trim();
    db.with_conn(|conn| {
        if applied > 0 {
            conn.execute(
                "UPDATE client_protection_configs
                 SET delivery_status = ?1, delivery_error = ?2, delivery_updated_at = ?3, updated_at = ?3, applied_revision = ?4
                 WHERE client = ?5",
                params![status, msg, now_str, applied as i64, uuid],
            )?;
        } else {
            conn.execute(
                "UPDATE client_protection_configs
                 SET delivery_status = ?1, delivery_error = ?2, delivery_updated_at = ?3, updated_at = ?3
                 WHERE client = ?4",
                params![status, msg, now_str, uuid],
            )?;
        }
        Ok(())
    })
}

pub fn save_capability(
    db: &DbCore,
    uuid: &str,
    cap: &v2::ProtectionCapability,
) -> Result<(), String> {
    let uuid = uuid.trim();
    if uuid.is_empty() {
        return Ok(());
    }
    let _ = ensure_config(db, uuid);
    let now_str = format_db_time(Utc::now());
    let raw = serde_json::to_string(cap).unwrap_or_default();
    db.with_conn(|conn| {
        conn.execute(
            "UPDATE client_protection_configs
             SET capability_json = ?1, capability_at = ?2, updated_at = ?2
             WHERE client = ?3",
            params![raw, now_str, uuid],
        )?;
        Ok(())
    })
}

pub fn capability_from_row(row: Option<&ClientProtectionConfig>) -> Option<v2::ProtectionCapability> {
    let row = row?;
    if row.capability_json.trim().is_empty() {
        return None;
    }
    serde_json::from_str(&row.capability_json).ok()
}

pub fn activity_cutoff(now: DateTime<Utc>) -> DateTime<Utc> {
    now - ChronoDuration::days(ACTIVITY_RETENTION_DAYS)
}

pub fn parse_activity_time(value: &str) -> Option<DateTime<Utc>> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

fn protection_ban_live(status: &str, expires_at: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    status != v2::PROTECTION_BAN_REVOKED
        && expires_at.map_or(false, |exp| !is_zero_time(exp) && exp > now)
}

pub fn protection_activity_stale(
    status: &str,
    created_at: Option<DateTime<Utc>>,
    expires_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> bool {
    if protection_ban_live(status, expires_at, now) {
        return false;
    }
    let cutoff = activity_cutoff(now);
    let created = created_at.filter(|t| !is_zero_time(*t));
    let expires = expires_at.filter(|t| !is_zero_time(*t));
    if let Some(exp) = expires {
        if v2::protection_ban_never(exp) {
            return created.map_or(false, |c| c <= cutoff);
        }
    }
    let last = match (created, expires) {
        (Some(c), Some(e)) => Some(if e > c { e } else { c }),
        (Some(c), None) => Some(c),
        (None, Some(e)) => Some(e),
        (None, None) => None,
    };
    last.map_or(false, |t| t <= cutoff)
}

pub fn prune_report_hits(
    hits: Vec<v2::ProtectionBanReason>,
    now: DateTime<Utc>,
) -> Vec<v2::ProtectionBanReason> {
    let mut out: Vec<v2::ProtectionBanReason> = hits
        .into_iter()
        .filter(|hit| {
            !protection_activity_stale(
                &hit.status,
                parse_activity_time(&hit.created_at),
                parse_activity_time(&hit.expires_at),
                now,
            )
        })
        .collect();
    if out.len() > MAX_STORED_OBSERVE_HITS {
        let start = out.len() - MAX_STORED_OBSERVE_HITS;
        out = out.split_off(start);
    }
    out
}

pub fn prune_expired_activity(db: &DbCore, now: DateTime<Utc>) -> Result<(), String> {
    let cutoff_str = format_db_time(activity_cutoff(now));
    let stale_cutoff_str = format_db_time(now - ChronoDuration::days(30));
    let now_str = format_db_time(now);

    db.with_conn(|conn| {
        loop {
            let mut stmt = conn.prepare(
                "SELECT ban_id FROM protection_bans
                 WHERE (status = ?1 AND created_at < ?2) OR expires_at < ?2
                 LIMIT ?3",
            )?;
            let ids: Vec<String> = stmt
                .query_map(
                    params![v2::PROTECTION_BAN_REVOKED, cutoff_str, ACTIVITY_CLEANUP_BATCH],
                    |r| r.get(0),
                )?
                .collect::<Result<Vec<_>, _>>()?;
            if ids.is_empty() {
                break;
            }
            let placeholders = vec!["?"; ids.len()].join(",");
            let del_sql = format!("DELETE FROM protection_bans WHERE ban_id IN ({placeholders})");
            conn.execute(&del_sql, rusqlite::params_from_iter(ids.iter()))?;
        }

        conn.execute(
            "DELETE FROM protection_revokes WHERE reset_at < ?1",
            params![stale_cutoff_str],
        )?;
        conn.execute(
            "DELETE FROM protection_upgrade_ops WHERE finished_at IS NOT NULL AND finished_at < ?1",
            params![stale_cutoff_str],
        )?;

        let sql = format!(
            "SELECT {CONFIG_COLS} FROM client_protection_configs WHERE report_json <> '' AND report_json <> 'null'"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows: Vec<ClientProtectionConfig> = stmt
            .query_map([], config_from_sql)?
            .collect::<Result<Vec<_>, _>>()?;
        for row in rows {
            let Some(mut report) = report_from_row(Some(&row)) else {
                continue;
            };
            if report.hits.is_empty() {
                continue;
            }
            let prev_len = report.hits.len();
            let next = prune_report_hits(report.hits.clone(), now);
            if next.len() == prev_len {
                continue;
            }
            report.hits = next;
            let raw = serde_json::to_string(&report).map_err(|e| {
                rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    e.to_string(),
                )))
            })?;
            conn.execute(
                "UPDATE client_protection_configs SET report_json = ?1, updated_at = ?2 WHERE client = ?3",
                params![raw, now_str, row.client],
            )?;
        }
        Ok(())
    })
}

pub fn save_report(
    db: &DbCore,
    uuid: &str,
    report: &v2::ProtectionReportParams,
) -> Result<(), String> {
    let uuid = uuid.trim();
    if uuid.is_empty() {
        return Ok(());
    }
    let row = ensure_config(db, uuid)?;
    let mut merged = report_from_row(Some(&row)).unwrap_or_default();
    if !report.source_stats.is_empty() {
        merged.source_stats = report.source_stats.clone();
    }
    if !report.hits.is_empty() {
        merged.hits.extend(report.hits.iter().cloned());
        merged.hits = prune_report_hits(merged.hits, Utc::now());
    }
    if !report.nflog.is_empty() {
        merged.nflog = report.nflog.clone();
    }
    if report.config_rev > 0 {
        merged.config_rev = report.config_rev;
    }
    if !report.error.trim().is_empty() {
        merged.error = report.error.clone();
    } else {
        merged.error.clear();
    }
    let raw = serde_json::to_string(&merged).map_err(|e| e.to_string())?;
    let now_str = format_db_time(Utc::now());
    db.with_conn(|conn| {
        conn.execute(
            "UPDATE client_protection_configs SET report_json = ?1, updated_at = ?2 WHERE client = ?3",
            params![raw, now_str, uuid],
        )?;
        Ok(())
    })
}

pub fn report_from_row(row: Option<&ClientProtectionConfig>) -> Option<v2::ProtectionReportParams> {
    let row = row?;
    if row.report_json.trim().is_empty() {
        return None;
    }
    serde_json::from_str(&row.report_json).ok()
}

pub fn list_groups(db: &DbCore) -> Result<Vec<ProtectionGroup>, String> {
    let sql = format!("SELECT {GROUP_COLS} FROM protection_groups ORDER BY name");
    db.with_conn(|conn| {
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map([], group_from_sql)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })
}

pub fn get_group(db: &DbCore, id: &str) -> Result<Option<ProtectionGroup>, String> {
    let sql = format!("SELECT {GROUP_COLS} FROM protection_groups WHERE id = ?1");
    db.with_conn(|conn| {
        conn.query_row(&sql, params![id], group_from_sql).optional()
    })
}

pub fn save_group(db: &DbCore, row: &mut ProtectionGroup) -> Result<(), String> {
    let now = Utc::now();
    if is_zero_time(row.created_at) {
        row.created_at = now;
    }
    row.updated_at = now;
    let created_str = format_db_time(row.created_at);
    let updated_str = format_db_time(row.updated_at);
    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO protection_groups (id, name, enabled, revision, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                enabled = excluded.enabled,
                revision = excluded.revision,
                updated_at = excluded.updated_at",
            params![
                row.id,
                row.name,
                i32::from(row.enabled),
                row.revision as i64,
                created_str,
                updated_str,
            ],
        )?;
        Ok(())
    })
}

pub fn due_client_uuids(db: &DbCore) -> Result<Vec<String>, String> {
    db.with_conn(|conn| {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let mut add = |id: String| {
            let trimmed = id.trim();
            if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
                out.push(trimmed.to_string());
            }
        };

        {
            let mut stmt = conn.prepare(
                "SELECT client FROM client_protection_configs
                 WHERE revision > 0 AND (applied_revision < revision OR delivery_status IN (?1, ?2, ?3, ?4, ''))",
            )?;
            let rows = stmt.query_map(
                params![DELIVERY_PENDING, DELIVERY_QUEUED, DELIVERY_SENT, DELIVERY_FAILED],
                |r| r.get::<_, String>(0),
            )?;
            for r in rows {
                add(r?);
            }
        }
        {
            let mut stmt = conn.prepare("SELECT client FROM protection_group_leaves")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            for r in rows {
                add(r?);
            }
        }
        {
            let mut stmt = conn.prepare(
                "SELECT protection_group_members.client
                 FROM protection_group_members
                 INNER JOIN protection_groups ON protection_groups.id = protection_group_members.group_id
                 WHERE protection_group_members.applied_revision < protection_groups.revision
                    OR protection_group_members.delivery_status IN (?1, ?2, ?3, ?4, '')",
            )?;
            let rows = stmt.query_map(
                params![DELIVERY_PENDING, DELIVERY_QUEUED, DELIVERY_SENT, DELIVERY_FAILED],
                |r| r.get::<_, String>(0),
            )?;
            for r in rows {
                add(r?);
            }
        }
        Ok(out)
    })
}

pub fn delete_group(db: &DbCore, id: &str) -> Result<(), String> {
    let id = id.trim();
    if id.is_empty() {
        return Ok(());
    }
    let now_str = format_db_time(Utc::now());
    let like = format!("%{}%", escape_like(id));
    db.with_conn_mut(|conn| {
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM protection_group_members WHERE group_id = ?1", params![id])?;
        tx.execute("DELETE FROM protection_revokes WHERE group_id = ?1", params![id])?;
        tx.execute("DELETE FROM protection_group_leaves WHERE group_id = ?1", params![id])?;

        let cfgs: Vec<(String, String)> = {
            let mut stmt = tx.prepare(
                r#"SELECT client, policies_json FROM client_protection_configs WHERE policies_json LIKE ?1 ESCAPE '\'"#,
            )?;
            let rows = stmt
                .query_map(params![like], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            rows
        };

        for (client, policies_json) in cfgs {
            let Ok(mut policies) = serde_json::from_str::<Vec<v2::ProtectionPolicy>>(&policies_json) else {
                continue;
            };
            let mut changed = false;
            for pol in &mut policies {
                if pol.group_id.trim() == id {
                    pol.group_id.clear();
                    changed = true;
                }
            }
            if !changed {
                continue;
            }
            tx.execute(
                "UPDATE client_protection_configs
                 SET policies_json = ?1,
                     revision = revision + 1,
                     delivery_status = ?2,
                     delivery_error = '',
                     delivery_updated_at = NULL,
                     updated_at = ?3
                 WHERE client = ?4",
                params![marshal_json_array(&policies), DELIVERY_PENDING, now_str, client],
            )?;
        }

        tx.execute("DELETE FROM protection_groups WHERE id = ?1", params![id])?;
        tx.commit()?;
        Ok(())
    })
}

pub fn event_before_reset(created: Option<DateTime<Utc>>, reset_at: Option<DateTime<Utc>>) -> bool {
    let (Some(c), Some(r)) = (created, reset_at) else {
        return true;
    };
    if is_zero_time(c) || is_zero_time(r) {
        return true;
    }
    c <= r
}

pub fn claim_shared_fanout(
    db: &DbCore,
    group_id: &str,
    source: &str,
    ip: &str,
    event_id: &str,
    created: Option<DateTime<Utc>>,
) -> Result<(u64, bool), String> {
    let group_id = group_id.trim();
    let source = source.trim();
    let ip = ip.trim();
    if group_id.is_empty() || source.is_empty() || ip.is_empty() {
        return Ok((0, false));
    }
    let now_str = format_db_time(Utc::now());
    let event_id = event_id.trim();

    db.with_conn_mut(|conn| {
        let tx = conn.transaction()?;
        let updated = tx.execute(
            "UPDATE protection_groups SET updated_at = ?1 WHERE id = ?2",
            params![now_str, group_id],
        )?;
        if updated == 0 {
            tx.commit()?;
            return Ok((0, false));
        }
        let enabled: bool = tx.query_row(
            "SELECT enabled FROM protection_groups WHERE id = ?1",
            params![group_id],
            |r| Ok(r.get::<_, i64>(0)? != 0),
        )?;
        if !enabled {
            tx.commit()?;
            return Ok((0, false));
        }
        let members: i64 = tx.query_row(
            "SELECT COUNT(*) FROM protection_group_members WHERE group_id = ?1 AND client = ?2",
            params![group_id, source],
            |r| r.get(0),
        )?;
        if members == 0 {
            tx.commit()?;
            return Ok((0, false));
        }
        let revoke: Option<ProtectionRevokeRow> = tx
            .query_row(
                "SELECT group_id, ip, revision, reset_at FROM protection_revokes WHERE group_id = ?1 AND ip = ?2",
                params![group_id, ip],
                revoke_from_sql,
            )
            .optional()?;
        if let Some(rev) = revoke {
            if event_before_reset(created, Some(rev.reset_at)) {
                tx.commit()?;
                return Ok((0, false));
            }
        }
        if !event_id.is_empty() {
            let status: Option<String> = tx
                .query_row(
                    "SELECT status FROM protection_bans WHERE event_id = ?1",
                    params![event_id],
                    |r| r.get(0),
                )
                .optional()?;
            if status.as_deref() == Some(v2::PROTECTION_BAN_REVOKED) {
                tx.commit()?;
                return Ok((0, false));
            }
        }
        tx.execute(
            "UPDATE protection_groups SET revision = revision + 1, updated_at = ?1 WHERE id = ?2",
            params![now_str, group_id],
        )?;
        let rev: i64 = tx.query_row(
            "SELECT revision FROM protection_groups WHERE id = ?1",
            params![group_id],
            |r| r.get(0),
        )?;
        tx.commit()?;
        Ok((rev.max(0) as u64, true))
    })
}

pub fn bump_group_revision(db: &DbCore, id: &str) -> Result<u64, String> {
    let id = id.trim();
    if id.is_empty() {
        return Ok(0);
    }
    let now_str = format_db_time(Utc::now());
    let mut not_found = false;
    let res = db.with_conn_mut(|conn| {
        let tx = conn.transaction()?;
        let affected = tx.execute(
            "UPDATE protection_groups SET revision = revision + 1, updated_at = ?1 WHERE id = ?2",
            params![now_str, id],
        )?;
        if affected == 0 {
            not_found = true;
            tx.rollback()?;
            return Ok(0u64);
        }
        let rev: i64 = tx.query_row(
            "SELECT revision FROM protection_groups WHERE id = ?1",
            params![id],
            |r| r.get(0),
        )?;
        tx.commit()?;
        Ok(rev.max(0) as u64)
    })?;
    if not_found {
        return Err(ERR_RECORD_NOT_FOUND.to_string());
    }
    Ok(res)
}

pub fn update_group_and_bump(
    db: &DbCore,
    id: &str,
    name: &str,
    enabled: bool,
) -> Result<ProtectionGroup, String> {
    let id = id.trim();
    if id.is_empty() {
        return Err(ERR_RECORD_NOT_FOUND.to_string());
    }
    let name = name.trim();
    let now_str = format_db_time(Utc::now());
    let sel_sql = format!("SELECT {GROUP_COLS} FROM protection_groups WHERE id = ?1");
    let mut not_found = false;
    let res = db.with_conn_mut(|conn| {
        let tx = conn.transaction()?;
        let affected = if name.is_empty() {
            tx.execute(
                "UPDATE protection_groups SET enabled = ?1, revision = revision + 1, updated_at = ?2 WHERE id = ?3",
                params![i32::from(enabled), now_str, id],
            )?
        } else {
            tx.execute(
                "UPDATE protection_groups SET name = ?1, enabled = ?2, revision = revision + 1, updated_at = ?3 WHERE id = ?4",
                params![name, i32::from(enabled), now_str, id],
            )?
        };
        if affected == 0 {
            not_found = true;
            tx.rollback()?;
            return Ok(None);
        }
        let row = tx.query_row(&sel_sql, params![id], group_from_sql)?;
        tx.commit()?;
        Ok(Some(row))
    })?;
    if not_found {
        return Err(ERR_RECORD_NOT_FOUND.to_string());
    }
    res.ok_or_else(|| ERR_RECORD_NOT_FOUND.to_string())
}

pub fn list_members(db: &DbCore, group_id: &str) -> Result<Vec<ProtectionGroupMember>, String> {
    let sql = format!("SELECT {MEMBER_COLS} FROM protection_group_members WHERE group_id = ?1");
    db.with_conn(|conn| {
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params![group_id], member_from_sql)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })
}

pub fn list_memberships(db: &DbCore, uuid: &str) -> Result<Vec<ProtectionGroupMember>, String> {
    let sql = format!("SELECT {MEMBER_COLS} FROM protection_group_members WHERE client = ?1");
    db.with_conn(|conn| {
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params![uuid], member_from_sql)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })
}

pub fn replace_members(db: &DbCore, group_id: &str, clients: &[String]) -> Result<(), String> {
    let now_str = format_db_time(Utc::now());
    db.with_conn_mut(|conn| {
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM protection_group_members WHERE group_id = ?1",
            params![group_id],
        )?;
        let mut seen = HashSet::new();
        for uuid in clients {
            let uuid = uuid.trim();
            if uuid.is_empty() || !seen.insert(uuid.to_string()) {
                continue;
            }
            tx.execute(
                "INSERT INTO protection_group_members (group_id, client, applied_revision, delivery_status, delivery_error, updated_at)
                 VALUES (?1, ?2, 0, '', '', ?3)",
                params![group_id, uuid, now_str],
            )?;
        }
        tx.commit()?;
        Ok(())
    })
}

pub fn is_member(db: &DbCore, group_id: &str, uuid: &str) -> bool {
    let group_id = group_id.trim();
    let uuid = uuid.trim();
    if group_id.is_empty() || uuid.is_empty() {
        return false;
    }
    db.with_conn(|conn| {
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM protection_group_members WHERE group_id = ?1 AND client = ?2",
            params![group_id, uuid],
            |r| r.get(0),
        )?;
        Ok(n > 0)
    })
    .unwrap_or(false)
}

pub fn record_leave(db: &DbCore, group_id: &str, uuid: &str, revision: u64) -> Result<(), String> {
    let group_id = group_id.trim();
    let uuid = uuid.trim();
    if group_id.is_empty() || uuid.is_empty() {
        return Ok(());
    }
    let now_str = format_db_time(Utc::now());
    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO protection_group_leaves (group_id, client, revision, delivery_status, delivery_error, delivery_updated_at, created_at)
             VALUES (?1, ?2, ?3, ?4, '', ?5, ?5)
             ON CONFLICT(group_id, client) DO UPDATE SET
                revision = excluded.revision,
                delivery_status = excluded.delivery_status,
                delivery_error = excluded.delivery_error,
                delivery_updated_at = excluded.delivery_updated_at,
                created_at = excluded.created_at",
            params![group_id, uuid, revision as i64, DELIVERY_PENDING, now_str],
        )?;
        Ok(())
    })
}

pub fn list_pending_leaves(db: &DbCore, uuid: &str) -> Result<Vec<ProtectionGroupLeave>, String> {
    let sql = format!("SELECT {LEAVE_COLS} FROM protection_group_leaves WHERE client = ?1");
    db.with_conn(|conn| {
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params![uuid.trim()], leave_from_sql)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })
}

pub fn clear_leave(db: &DbCore, group_id: &str, uuid: &str) -> Result<(), String> {
    db.with_conn(|conn| {
        conn.execute(
            "DELETE FROM protection_group_leaves WHERE group_id = ?1 AND client = ?2",
            params![group_id, uuid],
        )?;
        Ok(())
    })
}

pub fn mark_leave(
    db: &DbCore,
    group_id: &str,
    uuid: &str,
    status: &str,
    msg: &str,
) -> Result<(), String> {
    let now_str = format_db_time(Utc::now());
    db.with_conn(|conn| {
        conn.execute(
            "UPDATE protection_group_leaves
             SET delivery_status = ?1, delivery_error = ?2, delivery_updated_at = ?3
             WHERE group_id = ?4 AND client = ?5",
            params![status, msg.trim(), now_str, group_id, uuid],
        )?;
        Ok(())
    })
}

pub fn mark_member(
    db: &DbCore,
    group_id: &str,
    uuid: &str,
    status: &str,
    msg: &str,
    applied: u64,
) -> Result<(), String> {
    let now_str = format_db_time(Utc::now());
    db.with_conn(|conn| {
        if applied > 0 {
            conn.execute(
                "UPDATE protection_group_members
                 SET delivery_status = ?1, delivery_error = ?2, updated_at = ?3, applied_revision = ?4
                 WHERE group_id = ?5 AND client = ?6",
                params![status, msg.trim(), now_str, applied as i64, group_id, uuid],
            )?;
        } else {
            conn.execute(
                "UPDATE protection_group_members
                 SET delivery_status = ?1, delivery_error = ?2, updated_at = ?3
                 WHERE group_id = ?4 AND client = ?5",
                params![status, msg.trim(), now_str, group_id, uuid],
            )?;
        }
        Ok(())
    })
}

pub fn upsert_ban(db: &DbCore, row: ProtectionBan) -> Result<bool, String> {
    if !row.group_id.trim().is_empty() {
        return upsert_group_ban(db, row);
    }
    db.with_conn(|conn| upsert_ban_row_conn(conn, row))
}

fn upsert_group_ban(db: &DbCore, mut row: ProtectionBan) -> Result<bool, String> {
    let now_str = format_db_time(Utc::now());
    db.with_conn_mut(|conn| {
        let tx = conn.transaction()?;
        let affected = tx.execute(
            "UPDATE protection_groups SET updated_at = ?1 WHERE id = ?2",
            params![now_str, row.group_id],
        )?;
        if affected == 0 {
            row.group_id.clear();
            let inserted = upsert_ban_row_tx(&tx, row)?;
            tx.commit()?;
            return Ok(inserted);
        }
        let revoke: Option<ProtectionRevokeRow> = tx
            .query_row(
                "SELECT group_id, ip, revision, reset_at FROM protection_revokes WHERE group_id = ?1 AND ip = ?2",
                params![row.group_id, row.ip],
                revoke_from_sql,
            )
            .optional()?;
        if let Some(rev) = revoke {
            if event_before_reset(Some(row.created_at), Some(rev.reset_at)) {
                row.status = v2::PROTECTION_BAN_REVOKED.to_string();
                row.revoked_revision = rev.revision;
            }
        }
        let inserted = upsert_ban_row_tx(&tx, row)?;
        tx.commit()?;
        Ok(inserted)
    })
}

fn upsert_ban_row_conn(conn: &Connection, mut row: ProtectionBan) -> rusqlite::Result<bool> {
    if row.status.is_empty() {
        row.status = v2::PROTECTION_BAN_ACTIVE.to_string();
    }
    let existing: Option<String> = conn
        .query_row(
            "SELECT status FROM protection_bans WHERE event_id = ?1",
            params![row.event_id],
            |r| r.get(0),
        )
        .optional()?;
    let created_str = format_db_time(row.created_at);
    let expires_str = format_db_time(row.expires_at);
    match existing {
        None => {
            conn.execute(
                "INSERT INTO protection_bans (
                    ban_id, event_id, ip, source_node, policy_id, reason_type,
                    created_at, expires_at, group_id, status, revoked_revision
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    row.ban_id,
                    row.event_id,
                    row.ip,
                    row.source_node,
                    row.policy_id,
                    row.reason_type,
                    created_str,
                    expires_str,
                    row.group_id,
                    row.status,
                    row.revoked_revision as i64,
                ],
            )?;
            Ok(row.status == v2::PROTECTION_BAN_ACTIVE)
        }
        Some(prev) if prev == v2::PROTECTION_BAN_REVOKED && row.status == v2::PROTECTION_BAN_ACTIVE => {
            conn.execute(
                "UPDATE protection_bans
                 SET status = ?1, expires_at = ?2, created_at = ?3, source_node = ?4,
                     policy_id = ?5, reason_type = ?6, group_id = ?7, revoked_revision = 0
                 WHERE event_id = ?8",
                params![
                    v2::PROTECTION_BAN_ACTIVE,
                    expires_str,
                    created_str,
                    row.source_node,
                    row.policy_id,
                    row.reason_type,
                    row.group_id,
                    row.event_id,
                ],
            )?;
            Ok(true)
        }
        Some(prev) if prev == v2::PROTECTION_BAN_ACTIVE && row.status == v2::PROTECTION_BAN_REVOKED => {
            conn.execute(
                "UPDATE protection_bans SET status = ?1, revoked_revision = ?2 WHERE event_id = ?3",
                params![
                    v2::PROTECTION_BAN_REVOKED,
                    row.revoked_revision as i64,
                    row.event_id,
                ],
            )?;
            Ok(false)
        }
        Some(_) => Ok(false),
    }
}

fn upsert_ban_row_tx(tx: &Transaction<'_>, row: ProtectionBan) -> rusqlite::Result<bool> {
    upsert_ban_row_conn(tx, row)
}

pub fn get_ban_by_event(db: &DbCore, event_id: &str) -> Result<Option<ProtectionBan>, String> {
    let sql = format!("SELECT {BAN_COLS} FROM protection_bans WHERE event_id = ?1");
    db.with_conn(|conn| {
        conn.query_row(&sql, params![event_id], ban_from_sql)
            .optional()
    })
}

pub fn list_active_bans(db: &DbCore, uuid: &str) -> Result<Vec<ProtectionBan>, String> {
    let now_str = format_db_time(Utc::now());
    db.with_conn(|conn| {
        if uuid.is_empty() {
            let sql = format!(
                "SELECT {BAN_COLS} FROM protection_bans WHERE status = ?1 AND expires_at > ?2 ORDER BY expires_at"
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt
                .query_map(params![v2::PROTECTION_BAN_ACTIVE, now_str], ban_from_sql)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        } else {
            let sql = format!(
                "SELECT {BAN_COLS} FROM protection_bans
                 WHERE status = ?1 AND expires_at > ?2
                   AND (source_node = ?3 OR group_id IN (SELECT group_id FROM protection_group_members WHERE client = ?3))
                 ORDER BY expires_at"
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt
                .query_map(
                    params![v2::PROTECTION_BAN_ACTIVE, now_str, uuid],
                    ban_from_sql,
                )?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        }
    })
}

pub fn list_recent_bans(
    db: &DbCore,
    uuid: &str,
    limit: i64,
) -> Result<Vec<ProtectionBan>, String> {
    let limit = if limit <= 0 {
        MAX_STORED_ACTIVITY_BANS
    } else {
        limit
    };
    db.with_conn(|conn| {
        if uuid.is_empty() {
            let sql = format!(
                "SELECT {BAN_COLS} FROM protection_bans ORDER BY created_at DESC LIMIT ?1"
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt
                .query_map(params![limit], ban_from_sql)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        } else {
            let sql = format!(
                "SELECT {BAN_COLS} FROM protection_bans
                 WHERE source_node = ?1 OR group_id IN (SELECT group_id FROM protection_group_members WHERE client = ?1)
                 ORDER BY created_at DESC LIMIT ?2"
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt
                .query_map(params![uuid, limit], ban_from_sql)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        }
    })
}

pub fn list_group_bans(db: &DbCore, group_id: &str) -> Result<Vec<ProtectionBan>, String> {
    let now_str = format_db_time(Utc::now());
    let sql = format!(
        "SELECT {BAN_COLS} FROM protection_bans WHERE group_id = ?1 AND status = ?2 AND expires_at > ?3"
    );
    db.with_conn(|conn| {
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(
                params![group_id, v2::PROTECTION_BAN_ACTIVE, now_str],
                ban_from_sql,
            )?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })
}

pub fn revoke_group_ip(
    db: &DbCore,
    group_id: &str,
    ip: &str,
    reset_at: DateTime<Utc>,
) -> Result<u64, String> {
    let group_id = group_id.trim();
    if group_id.is_empty() {
        return Ok(0);
    }
    let now_str = format_db_time(Utc::now());
    let reset_str = format_db_time(reset_at);
    let mut not_found = false;
    let rev = db.with_conn_mut(|conn| {
        let tx = conn.transaction()?;
        let affected = tx.execute(
            "UPDATE protection_groups SET revision = revision + 1, updated_at = ?1 WHERE id = ?2",
            params![now_str, group_id],
        )?;
        if affected == 0 {
            not_found = true;
            tx.rollback()?;
            return Ok(0u64);
        }
        let rev: i64 = tx.query_row(
            "SELECT revision FROM protection_groups WHERE id = ?1",
            params![group_id],
            |r| r.get(0),
        )?;
        tx.execute(
            "UPDATE protection_bans SET status = ?1, revoked_revision = ?2
             WHERE group_id = ?3 AND ip = ?4 AND status = ?5",
            params![
                v2::PROTECTION_BAN_REVOKED,
                rev,
                group_id,
                ip,
                v2::PROTECTION_BAN_ACTIVE,
            ],
        )?;
        tx.execute(
            "INSERT INTO protection_revokes (group_id, ip, revision, reset_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(group_id, ip) DO UPDATE SET
                revision = excluded.revision,
                reset_at = excluded.reset_at",
            params![group_id, ip, rev, reset_str],
        )?;
        tx.commit()?;
        Ok(rev.max(0) as u64)
    })?;
    if not_found {
        return Err(ERR_RECORD_NOT_FOUND.to_string());
    }
    Ok(rev)
}

pub fn load_group_snapshot(
    db: &DbCore,
    group_id: &str,
) -> Result<(u64, Vec<ProtectionBan>, HashMap<String, v2::ProtectionRevoke>), String> {
    let now_str = format_db_time(Utc::now());
    let ban_sql = format!(
        "SELECT {BAN_COLS} FROM protection_bans WHERE group_id = ?1 AND status = ?2 AND expires_at > ?3"
    );
    let mut not_found = false;
    let out = db.with_conn_mut(|conn| {
        let tx = conn.transaction()?;
        let rev_opt: Option<i64> = tx
            .query_row(
                "SELECT revision FROM protection_groups WHERE id = ?1",
                params![group_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(rev_raw) = rev_opt else {
            not_found = true;
            tx.rollback()?;
            return Ok((0u64, Vec::new(), HashMap::new()));
        };
        let revision = rev_raw.max(0) as u64;
        let bans: Vec<ProtectionBan> = {
            let mut stmt = tx.prepare(&ban_sql)?;
            let rows = stmt
                .query_map(
                    params![group_id, v2::PROTECTION_BAN_ACTIVE, now_str],
                    ban_from_sql,
                )?
                .collect::<Result<Vec<_>, _>>()?;
            rows
        };
        let revoke_rows: Vec<ProtectionRevokeRow> = {
            let mut stmt = tx.prepare(
                "SELECT group_id, ip, revision, reset_at FROM protection_revokes WHERE group_id = ?1",
            )?;
            let rows = stmt
                .query_map(params![group_id], revoke_from_sql)?
                .collect::<Result<Vec<_>, _>>()?;
            rows
        };
        tx.commit()?;

        let mut revoked = HashMap::new();
        let mut reset_map = HashMap::new();
        for row in revoke_rows {
            revoked.insert(
                row.ip.clone(),
                v2::ProtectionRevoke {
                    revision: row.revision,
                    reset_at: row
                        .reset_at
                        .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
                },
            );
            reset_map.insert(row.ip, row.reset_at);
        }
        let kept: Vec<ProtectionBan> = bans
            .into_iter()
            .filter(|ban| {
                if let Some(&reset) = reset_map.get(&ban.ip) {
                    !event_before_reset(Some(ban.created_at), Some(reset))
                } else {
                    true
                }
            })
            .collect();
        Ok((revision, kept, revoked))
    })?;
    if not_found {
        return Err(ERR_RECORD_NOT_FOUND.to_string());
    }
    Ok(out)
}

pub fn revoke_local_ip(db: &DbCore, uuid: &str, ip: &str) -> Result<usize, String> {
    db.with_conn(|conn| {
        let n = conn.execute(
            "UPDATE protection_bans SET status = ?1
             WHERE source_node = ?2 AND ip = ?3 AND group_id = ''
               AND reason_type IN (?4, ?5, ?6) AND status = ?7",
            params![
                v2::PROTECTION_BAN_REVOKED,
                uuid,
                ip,
                v2::PROTECTION_AUTO_BAN_REASONS[0],
                v2::PROTECTION_AUTO_BAN_REASONS[1],
                v2::PROTECTION_AUTO_BAN_REASONS[2],
                v2::PROTECTION_BAN_ACTIVE,
            ],
        )?;
        Ok(n)
    })
}

pub fn has_grouped_ban(db: &DbCore, uuid: &str, ip: &str) -> bool {
    let uuid = uuid.trim();
    let ip = ip.trim();
    if uuid.is_empty() || ip.is_empty() {
        return false;
    }
    let now_str = format_db_time(Utc::now());
    db.with_conn(|conn| {
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM protection_bans
             WHERE ip = ?1 AND status = ?2 AND group_id <> '' AND expires_at > ?3
               AND (source_node = ?4 OR group_id IN (SELECT group_id FROM protection_group_members WHERE client = ?4))",
            params![ip, v2::PROTECTION_BAN_ACTIVE, now_str, uuid],
            |r| r.get(0),
        )?;
        Ok(n > 0)
    })
    .unwrap_or(false)
}

pub fn local_auto_source_nodes(db: &DbCore, group_id: &str, ip: &str) -> HashSet<String> {
    db.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT DISTINCT source_node FROM protection_bans
             WHERE ip = ?1 AND reason_type IN (?2, ?3, ?4)
               AND (group_id = ?5 OR (group_id = '' AND source_node IN (SELECT client FROM protection_group_members WHERE group_id = ?5)))",
        )?;
        let rows = stmt
            .query_map(
                params![
                    ip,
                    v2::PROTECTION_AUTO_BAN_REASONS[0],
                    v2::PROTECTION_AUTO_BAN_REASONS[1],
                    v2::PROTECTION_AUTO_BAN_REASONS[2],
                    group_id,
                ],
                |r| r.get::<_, String>(0),
            )?
            .collect::<Result<HashSet<_>, _>>()?;
        Ok(rows)
    })
    .unwrap_or_default()
}

pub fn revoke_whitelisted(db: &DbCore, uuid: &str, ips: &[String]) -> Result<(), String> {
    if ips.is_empty() {
        return Ok(());
    }
    db.with_conn(|conn| {
        let placeholders = vec!["?"; ips.len()].join(",");
        let sql = format!(
            "UPDATE protection_bans SET status = ?
             WHERE status = ? AND ip IN ({placeholders})
               AND (source_node = ? OR group_id IN (SELECT group_id FROM protection_group_members WHERE client = ?))"
        );
        let mut bind: Vec<rusqlite::types::Value> = Vec::with_capacity(ips.len() + 4);
        bind.push(rusqlite::types::Value::Text(
            v2::PROTECTION_BAN_REVOKED.to_string(),
        ));
        bind.push(rusqlite::types::Value::Text(
            v2::PROTECTION_BAN_ACTIVE.to_string(),
        ));
        for ip in ips {
            bind.push(rusqlite::types::Value::Text(ip.clone()));
        }
        bind.push(rusqlite::types::Value::Text(uuid.to_string()));
        bind.push(rusqlite::types::Value::Text(uuid.to_string()));
        conn.execute(&sql, rusqlite::params_from_iter(bind.iter()))?;
        Ok(())
    })
}

pub fn list_revokes(
    db: &DbCore,
    group_id: &str,
) -> Result<HashMap<String, v2::ProtectionRevoke>, String> {
    db.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT group_id, ip, revision, reset_at FROM protection_revokes WHERE group_id = ?1",
        )?;
        let rows = stmt
            .query_map(params![group_id], revoke_from_sql)?
            .collect::<Result<Vec<_>, _>>()?;
        let mut out = HashMap::new();
        for row in rows {
            out.insert(
                row.ip,
                v2::ProtectionRevoke {
                    revision: row.revision,
                    reset_at: row
                        .reset_at
                        .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
                },
            );
        }
        Ok(out)
    })
}

pub fn save_upgrade_op(db: &DbCore, row: &ProtectionUpgradeOp) -> Result<(), String> {
    let started_str = format_db_time(row.started_at);
    let finished_str = row.finished_at.map(format_db_time);
    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO protection_upgrade_ops (id, client, phase, started_at, finished_at, result, error, request_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
                client = excluded.client,
                phase = excluded.phase,
                started_at = excluded.started_at,
                finished_at = excluded.finished_at,
                result = excluded.result,
                error = excluded.error,
                request_id = excluded.request_id",
            params![
                row.id,
                row.client,
                row.phase,
                started_str,
                finished_str,
                row.result,
                row.error,
                row.request_id,
            ],
        )?;
        Ok(())
    })
}

pub fn latest_upgrade_op(db: &DbCore, uuid: &str) -> Result<Option<ProtectionUpgradeOp>, String> {
    let sql = format!(
        "SELECT {UPGRADE_COLS} FROM protection_upgrade_ops WHERE client = ?1 ORDER BY started_at DESC LIMIT 1"
    );
    db.with_conn(|conn| {
        conn.query_row(&sql, params![uuid], upgrade_from_sql)
            .optional()
    })
}

pub fn active_upgrade_op(db: &DbCore, uuid: &str) -> Result<Option<ProtectionUpgradeOp>, String> {
    let sql = format!(
        "SELECT {UPGRADE_COLS} FROM protection_upgrade_ops
         WHERE client = ?1 AND finished_at IS NULL
         ORDER BY started_at DESC LIMIT 1"
    );
    db.with_conn(|conn| {
        conn.query_row(&sql, params![uuid], upgrade_from_sql)
            .optional()
    })
}

pub fn delete_client(db: &DbCore, uuid: &str) -> Result<(), String> {
    db.with_conn_mut(|conn| {
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM client_protection_configs WHERE client = ?1",
            params![uuid],
        )?;
        tx.execute(
            "DELETE FROM protection_group_members WHERE client = ?1",
            params![uuid],
        )?;
        tx.execute(
            "DELETE FROM protection_group_leaves WHERE client = ?1",
            params![uuid],
        )?;
        tx.execute(
            "DELETE FROM protection_bans WHERE source_node = ?1",
            params![uuid],
        )?;
        tx.execute(
            "DELETE FROM protection_upgrade_ops WHERE client = ?1",
            params![uuid],
        )?;
        tx.commit()?;
        Ok(())
    })
}
