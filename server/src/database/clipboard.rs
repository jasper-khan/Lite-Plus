use chrono::Utc;
use rusqlite::{params, OptionalExtension, Row};
use serde_json::{Map, Value};

use crate::database::dbcore::{format_db_time, parse_db_time, DbCore};
use crate::database::models::Clipboard;

fn row_to_clipboard(row: &Row<'_>) -> Result<Clipboard, rusqlite::Error> {
    let created_raw: Option<String> = row.get(5)?;
    let updated_raw: Option<String> = row.get(6)?;
    Ok(Clipboard {
        id: row.get(0)?,
        text: row.get::<_, Option<String>>(1)?.unwrap_or_default(),
        name: row.get::<_, Option<String>>(2)?.unwrap_or_default(),
        weight: row.get::<_, Option<i32>>(3)?.unwrap_or(0),
        remark: row.get::<_, Option<String>>(4)?.unwrap_or_default(),
        created_at: parse_db_time(created_raw),
        updated_at: parse_db_time(updated_raw),
    })
}

pub fn create_clipboard(db: &DbCore, cb: &mut Clipboard) -> Result<(), String> {
    let now = Utc::now();
    cb.created_at = now;
    cb.updated_at = now;
    let now_str = format_db_time(now);
    let id = db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO clipboards (text, name, weight, remark, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![cb.text, cb.name, cb.weight, cb.remark, now_str, now_str],
        )?;
        Ok(conn.last_insert_rowid())
    })?;
    cb.id = id;
    Ok(())
}

pub fn get_clipboard_by_id(db: &DbCore, id: i64) -> Result<Clipboard, String> {
    let found = db.with_conn(|conn| {
        conn.query_row(
            "SELECT id, text, name, weight, remark, created_at, updated_at FROM clipboards WHERE id = ?1",
            params![id],
            row_to_clipboard,
        )
        .optional()
    })?;
    found.ok_or_else(|| "record not found".to_string())
}

pub fn update_clipboard_fields(
    db: &DbCore,
    id: i64,
    fields: &Map<String, Value>,
) -> Result<(), String> {
    let now_str = format_db_time(Utc::now());
    let mut sets: Vec<String> = Vec::new();
    let mut values: Vec<rusqlite::types::Value> = Vec::new();

    for (key, val) in fields {
        match key.as_str() {
            "text" => {
                sets.push("text = ?".to_string());
                values.push(rusqlite::types::Value::Text(
                    val.as_str().unwrap_or_default().to_string(),
                ));
            }
            "name" => {
                sets.push("name = ?".to_string());
                values.push(rusqlite::types::Value::Text(
                    val.as_str().unwrap_or_default().to_string(),
                ));
            }
            "remark" => {
                sets.push("remark = ?".to_string());
                values.push(rusqlite::types::Value::Text(
                    val.as_str().unwrap_or_default().to_string(),
                ));
            }
            "weight" => {
                let w = val
                    .as_i64()
                    .or_else(|| val.as_f64().map(|f| f as i64))
                    .unwrap_or(0);
                sets.push("weight = ?".to_string());
                values.push(rusqlite::types::Value::Integer(w));
            }
            _ => {}
        }
    }
    sets.push("updated_at = ?".to_string());
    values.push(rusqlite::types::Value::Text(now_str));
    values.push(rusqlite::types::Value::Integer(id));

    let sql = format!("UPDATE clipboards SET {} WHERE id = ?", sets.join(", "));
    db.with_conn(|conn| {
        conn.execute(&sql, rusqlite::params_from_iter(values.iter()))?;
        Ok(())
    })
}

pub fn delete_clipboard(db: &DbCore, id: i64) -> Result<(), String> {
    let _ = get_clipboard_by_id(db, id)?;
    db.with_conn(|conn| {
        conn.execute("DELETE FROM clipboards WHERE id = ?1", params![id])?;
        Ok(())
    })
}

pub fn delete_clipboard_batch(db: &DbCore, ids: &[i64]) -> Result<(), String> {
    if ids.is_empty() {
        return Ok(());
    }
    let placeholders = vec!["?"; ids.len()].join(", ");
    let sql = format!("DELETE FROM clipboards WHERE id IN ({placeholders})");
    db.with_conn(|conn| {
        conn.execute(&sql, rusqlite::params_from_iter(ids.iter()))?;
        Ok(())
    })
}

pub fn list_clipboard(db: &DbCore) -> Result<Vec<Clipboard>, String> {
    db.with_conn(|conn| {
        let mut st = conn.prepare(
            "SELECT id, text, name, weight, remark, created_at, updated_at FROM clipboards",
        )?;
        let rows = st.query_map([], row_to_clipboard)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    })
}
