use chrono::Utc;
use rusqlite::{params, OptionalExtension, Row};

use crate::database::dbcore::{format_db_time, parse_db_time, parse_db_time_opt, DbCore};
use crate::database::models::ClientFirewallIntent;
use crate::protocol::v2;

pub const DELIVERY_PENDING: &str = "pending";
pub const DELIVERY_QUEUED: &str = "queued";
pub const DELIVERY_SENT: &str = "sent";
pub const DELIVERY_APPLIED: &str = "applied";
pub const DELIVERY_FAILED: &str = "failed";
pub const DELIVERY_UNSUPPORTED: &str = "unsupported";

const SELECT_COLUMNS: &str = "client, revision, block_ping4, block_ping6, default_deny4, default_deny6, ssh_port, omit_keep, rules_json, delivery_status, delivery_error, applied_revision, snapshot_json, snapshot_at, delivery_updated_at, created_at, updated_at";

fn row_from_sql(r: &Row<'_>) -> rusqlite::Result<ClientFirewallIntent> {
    Ok(ClientFirewallIntent {
        client: r.get(0)?,
        revision: r.get::<_, i64>(1)?.max(0) as u64,
        block_ping4: r.get::<_, i64>(2)? != 0,
        block_ping6: r.get::<_, i64>(3)? != 0,
        default_deny4: r.get::<_, i64>(4)? != 0,
        default_deny6: r.get::<_, i64>(5)? != 0,
        ssh_port: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
        omit_keep: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
        rules_json: r
            .get::<_, Option<String>>(8)?
            .unwrap_or_else(|| "[]".to_string()),
        delivery_status: r.get::<_, Option<String>>(9)?.unwrap_or_default(),
        delivery_error: r.get::<_, Option<String>>(10)?.unwrap_or_default(),
        applied_revision: r.get::<_, i64>(11)?.max(0) as u64,
        snapshot_json: r.get::<_, Option<String>>(12)?.unwrap_or_default(),
        snapshot_at: parse_db_time_opt(r.get::<_, Option<String>>(13)?),
        delivery_updated_at: parse_db_time_opt(r.get::<_, Option<String>>(14)?),
        created_at: parse_db_time(r.get::<_, Option<String>>(15)?),
        updated_at: parse_db_time(r.get::<_, Option<String>>(16)?),
    })
}

pub fn get(db: &DbCore, client_uuid: &str) -> Result<Option<ClientFirewallIntent>, String> {
    let client_uuid = client_uuid.trim();
    if client_uuid.is_empty() {
        return Ok(None);
    }
    let sql = format!("SELECT {SELECT_COLUMNS} FROM client_firewall_intents WHERE client = ?1");
    db.with_conn(|conn| {
        conn.query_row(&sql, params![client_uuid], row_from_sql)
            .optional()
    })
}

pub fn save_intent(
    db: &DbCore,
    client_uuid: &str,
    mut intent: v2::FirewallIntent,
) -> Result<ClientFirewallIntent, String> {
    let client_uuid = client_uuid.trim();
    let now = Utc::now();
    let raw = serde_json::to_string(&intent.rules).map_err(|e| e.to_string())?;
    let mut row = match get(db, client_uuid)? {
        Some(existing) => existing,
        None => ClientFirewallIntent {
            client: client_uuid.to_string(),
            revision: 0,
            block_ping4: false,
            block_ping6: false,
            default_deny4: false,
            default_deny6: false,
            ssh_port: String::new(),
            omit_keep: String::new(),
            rules_json: "[]".to_string(),
            delivery_status: String::new(),
            delivery_error: String::new(),
            applied_revision: 0,
            snapshot_json: String::new(),
            snapshot_at: None,
            delivery_updated_at: None,
            created_at: now,
            updated_at: now,
        },
    };
    v2::unify_paired_policy(&mut intent);
    row.revision += 1;
    row.block_ping4 = intent.block_ping4;
    row.block_ping6 = intent.block_ping6;
    row.default_deny4 = intent.default_deny4;
    row.default_deny6 = intent.default_deny6;
    row.ssh_port = intent.ssh_port.trim().to_string();
    row.omit_keep = intent.omit_keep.join(",");
    row.rules_json = raw;
    row.delivery_status = DELIVERY_PENDING.to_string();
    row.delivery_error.clear();
    row.updated_at = now;
    row.delivery_updated_at = Some(now);

    let now_str = format_db_time(now);
    let created_str = format_db_time(row.created_at);
    let snap_at_str = row.snapshot_at.map(format_db_time);

    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO client_firewall_intents (
                client, revision, block_ping4, block_ping6, default_deny4, default_deny6,
                ssh_port, omit_keep, rules_json, delivery_status, delivery_error,
                applied_revision, snapshot_json, snapshot_at, delivery_updated_at,
                created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
             ON CONFLICT(client) DO UPDATE SET
                revision = excluded.revision,
                block_ping4 = excluded.block_ping4,
                block_ping6 = excluded.block_ping6,
                default_deny4 = excluded.default_deny4,
                default_deny6 = excluded.default_deny6,
                ssh_port = excluded.ssh_port,
                omit_keep = excluded.omit_keep,
                rules_json = excluded.rules_json,
                delivery_status = excluded.delivery_status,
                delivery_error = excluded.delivery_error,
                applied_revision = excluded.applied_revision,
                snapshot_json = excluded.snapshot_json,
                snapshot_at = excluded.snapshot_at,
                delivery_updated_at = excluded.delivery_updated_at,
                updated_at = excluded.updated_at",
            params![
                row.client,
                row.revision as i64,
                i32::from(row.block_ping4),
                i32::from(row.block_ping6),
                i32::from(row.default_deny4),
                i32::from(row.default_deny6),
                row.ssh_port,
                row.omit_keep,
                row.rules_json,
                row.delivery_status,
                row.delivery_error,
                row.applied_revision as i64,
                row.snapshot_json,
                snap_at_str,
                now_str,
                created_str,
                now_str,
            ],
        )?;
        Ok(())
    })?;
    Ok(row)
}

pub fn intent_from_row(row: Option<&ClientFirewallIntent>) -> v2::FirewallIntent {
    let Some(row) = row else {
        return v2::FirewallIntent {
            rules: Vec::new(),
            ..Default::default()
        };
    };
    let rules: Vec<v2::FirewallRule> = if row.rules_json.trim().is_empty() {
        Vec::new()
    } else {
        serde_json::from_str(&row.rules_json).unwrap_or_default()
    };
    let mut intent = v2::FirewallIntent {
        revision: row.revision,
        block_ping4: row.block_ping4,
        block_ping6: row.block_ping6,
        default_deny4: row.default_deny4,
        default_deny6: row.default_deny6,
        ssh_port: row.ssh_port.trim().to_string(),
        omit_keep: split_omit_keep(&row.omit_keep),
        rules,
    };
    v2::unify_paired_policy(&mut intent);
    intent
}

/// Repairs asymmetric v4/v6 paired policy flags in storage.
/// Updates real SQLite columns (`block_ping4`/`default_deny4` etc.), avoiding Go's GORM column-name typo bug.
pub fn heal_paired_policy(db: &DbCore, row: &mut ClientFirewallIntent) -> Result<bool, String> {
    let intent = intent_from_row(Some(row));
    if row.block_ping4 == intent.block_ping4
        && row.block_ping6 == intent.block_ping6
        && row.default_deny4 == intent.default_deny4
        && row.default_deny6 == intent.default_deny6
    {
        return Ok(false);
    }
    let now = Utc::now();
    let now_str = format_db_time(now);
    db.with_conn(|conn| {
        conn.execute(
            "UPDATE client_firewall_intents
             SET block_ping4 = ?1, block_ping6 = ?2, default_deny4 = ?3, default_deny6 = ?4, updated_at = ?5
             WHERE client = ?6",
            params![
                i32::from(intent.block_ping4),
                i32::from(intent.block_ping6),
                i32::from(intent.default_deny4),
                i32::from(intent.default_deny6),
                now_str,
                row.client,
            ],
        )?;
        Ok(())
    })?;
    row.block_ping4 = intent.block_ping4;
    row.block_ping6 = intent.block_ping6;
    row.default_deny4 = intent.default_deny4;
    row.default_deny6 = intent.default_deny6;
    row.updated_at = now;
    Ok(true)
}

fn split_omit_keep(raw: &str) -> Vec<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Vec::new();
    }
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

pub fn mark_delivery(
    db: &DbCore,
    client_uuid: &str,
    status: &str,
    message: &str,
    applied_revision: u64,
) -> Result<(), String> {
    let now_str = format_db_time(Utc::now());
    let msg = message.trim();
    db.with_conn(|conn| {
        if applied_revision > 0 {
            conn.execute(
                "UPDATE client_firewall_intents
                 SET delivery_status = ?1, delivery_error = ?2, delivery_updated_at = ?3, updated_at = ?3, applied_revision = ?4
                 WHERE client = ?5",
                params![status, msg, now_str, applied_revision as i64, client_uuid],
            )?;
        } else {
            conn.execute(
                "UPDATE client_firewall_intents
                 SET delivery_status = ?1, delivery_error = ?2, delivery_updated_at = ?3, updated_at = ?3
                 WHERE client = ?4",
                params![status, msg, now_str, client_uuid],
            )?;
        }
        Ok(())
    })
}

pub fn revert_ssh_port(db: &DbCore, client_uuid: &str, port: &str) -> Result<(), String> {
    let client_uuid = client_uuid.trim();
    if client_uuid.is_empty() {
        return Ok(());
    }
    let now_str = format_db_time(Utc::now());
    db.with_conn(|conn| {
        conn.execute(
            "UPDATE client_firewall_intents SET ssh_port = ?1, updated_at = ?2 WHERE client = ?3",
            params![port.trim(), now_str, client_uuid],
        )?;
        Ok(())
    })
}

pub fn save_snapshot(
    db: &DbCore,
    client_uuid: &str,
    snapshot: &v2::FirewallResultParams,
) -> Result<(), String> {
    let client_uuid = client_uuid.trim();
    if client_uuid.is_empty() {
        return Ok(());
    }
    let _ = ensure_row(db, client_uuid);
    let raw = serde_json::to_string(snapshot).map_err(|e| e.to_string())?;
    let now_str = format_db_time(Utc::now());
    db.with_conn(|conn| {
        conn.execute(
            "UPDATE client_firewall_intents
             SET snapshot_json = ?1, snapshot_at = ?2, updated_at = ?2
             WHERE client = ?3",
            params![raw, now_str, client_uuid],
        )?;
        Ok(())
    })
}

pub fn snapshot_from_row(row: Option<&ClientFirewallIntent>) -> Option<v2::FirewallResultParams> {
    let row = row?;
    if row.snapshot_json.trim().is_empty() {
        return None;
    }
    serde_json::from_str(&row.snapshot_json).ok()
}

pub fn due_applies(db: &DbCore) -> Result<Vec<ClientFirewallIntent>, String> {
    let sql = format!(
        "SELECT {SELECT_COLUMNS} FROM client_firewall_intents
         WHERE revision > applied_revision AND delivery_status IN (?1, ?2, ?3, ?4)"
    );
    db.with_conn(|conn| {
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(
            params![DELIVERY_PENDING, DELIVERY_QUEUED, DELIVERY_SENT, DELIVERY_FAILED],
            row_from_sql,
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    })
}

pub fn disable_default_deny(db: &DbCore, client_uuid: &str) -> Result<(), String> {
    let client_uuid = client_uuid.trim();
    if client_uuid.is_empty() {
        return Ok(());
    }
    let now_str = format_db_time(Utc::now());
    db.with_conn(|conn| {
        conn.execute(
            "UPDATE client_firewall_intents
             SET default_deny4 = 0, default_deny6 = 0, updated_at = ?1
             WHERE client = ?2",
            params![now_str, client_uuid],
        )?;
        Ok(())
    })
}

pub fn delete_client(db: &DbCore, client_uuid: &str) -> Result<(), String> {
    db.with_conn(|conn| {
        conn.execute(
            "DELETE FROM client_firewall_intents WHERE client = ?1",
            params![client_uuid],
        )?;
        Ok(())
    })
}

pub fn ensure_row(db: &DbCore, client_uuid: &str) -> Result<ClientFirewallIntent, String> {
    if let Some(existing) = get(db, client_uuid)? {
        return Ok(existing);
    }
    let now = Utc::now();
    let now_str = format_db_time(now);
    db.with_conn(|conn| {
        conn.execute(
            "INSERT OR IGNORE INTO client_firewall_intents (client, rules_json, created_at, updated_at)
             VALUES (?1, '[]', ?2, ?2)",
            params![client_uuid, now_str],
        )?;
        Ok(())
    })?;
    get(db, client_uuid)?.ok_or_else(|| "failed to ensure firewall row".to_string())
}

pub fn live_inbound_ids(db: &DbCore, node_uuid: &str) -> Option<std::collections::HashSet<String>> {
    db.with_conn(|conn| {
        let mut stmt =
            conn.prepare("SELECT id FROM nodemgt_inbounds WHERE node_uuid = ?1")?;
        let rows = stmt.query_map(params![node_uuid], |r| r.get::<_, String>(0))?;
        let mut out = std::collections::HashSet::new();
        for r in rows {
            let id = r?.trim().to_string();
            if !id.is_empty() {
                out.insert(id);
            }
        }
        Ok(out)
    })
    .ok()
}
