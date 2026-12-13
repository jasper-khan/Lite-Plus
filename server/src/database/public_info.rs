use std::collections::HashSet;
use std::fs;
use std::path::Path;

use rusqlite::{params, OptionalExtension};
use serde_json::{json, Map, Value};

use crate::database::config::{self, ConfigStore};
use crate::database::dbcore::DbCore;
use crate::database::models::ManagedThemeConfigurationItem;
use crate::web::public_ui::{find_theme_manifest_in_dir, DEFAULT_THEME};

pub fn get_public_info(db: &DbCore, cfg: &ConfigStore) -> Result<Map<String, Value>, String> {
    get_public_info_with_retention(db, cfg, None)
}

pub fn get_public_info_with_retention(
    db: &DbCore,
    cfg: &ConfigStore,
    retention: Option<(bool, i64)>,
) -> Result<Map<String, Value>, String> {
    let mut cst = cfg.get_settings()?;
    let all = cfg.get_all().unwrap_or_default();

    if !all.contains_key(config::SITENAME_KEY) {
        cst.sitename = config::DEFAULT_SITENAME.to_string();
    }
    if !all.contains_key(config::DESCRIPTION_KEY) {
        cst.description = config::DEFAULT_SITE_DESCRIPTION.to_string();
    }
    if !all.contains_key(config::THEME_KEY) {
        cst.theme = DEFAULT_THEME.to_string();
    }
    if !all.contains_key(config::OAUTH_PROVIDER_KEY) {
        cst.o_auth_provider = "github".to_string();
    }

    if cst.theme == DEFAULT_THEME {
        migrate_lite_theme_configuration(db)?;
    }

    let raw_tc: String = db
        .with_conn(|conn| {
            conn.query_row(
                "SELECT data FROM theme_configurations WHERE short = ?1",
                params![cst.theme],
                |r| r.get(0),
            )
            .optional()
        })?
        .unwrap_or_else(|| "{}".to_string());

    let mut tc_data: Map<String, Value> =
        serde_json::from_str(&raw_tc).unwrap_or_else(|_| Map::new());

    if !cst.theme.is_empty() && cst.theme != "default" {
        let theme_dir = db.data_dir.join("theme").join(&cst.theme);
        if let Some(manifest_path) = find_theme_manifest_in_dir(&theme_dir) {
            if let Ok(raw_manifest) = fs::read_to_string(&manifest_path) {
                apply_managed_theme_defaults(db, &raw_manifest, &mut tc_data)?;
            }
        }
    }

    let passkey_login: bool = db
        .with_conn(|conn| {
            let n: i64 =
                conn.query_row("SELECT COUNT(*) FROM passkey_credentials", [], |r| r.get(0))?;
            Ok(n > 0)
        })
        .unwrap_or(false);

    let (retention_all_positive, retention_max_days) = retention.unwrap_or((true, 30));

    let mut out = Map::new();
    out.insert("sitename".into(), json!(cst.sitename));
    out.insert("description".into(), json!(cst.description));
    out.insert("custom_head".into(), json!(cst.custom_head));
    out.insert("custom_body".into(), json!(cst.custom_body));
    out.insert("oauth_enable".into(), json!(cst.o_auth_enabled));
    out.insert("oauth_provider".into(), json!(cst.o_auth_provider));
    out.insert(
        "disable_password_login".into(),
        json!(cst.disable_password_login),
    );
    out.insert("passkey_login".into(), json!(passkey_login));
    out.insert(
        "cors_origin_check_enabled".into(),
        json!(cst.cors_origin_check_enabled),
    );
    out.insert("record_enabled".into(), json!(retention_all_positive));
    out.insert("record_preserve_time".into(), json!(retention_max_days * 24));
    out.insert(
        "ping_record_preserve_time".into(),
        json!(retention_max_days * 24),
    );
    out.insert("private_site".into(), json!(cst.private_site));
    out.insert(
        "visitor_audit_enabled".into(),
        json!(cst.visitor_audit_enabled),
    );
    out.insert("theme".into(), json!(cst.theme));
    out.insert("theme_settings".into(), Value::Object(tc_data));
    Ok(out)
}

fn migrate_lite_theme_configuration(db: &DbCore) -> Result<(), String> {
    let existing: Option<String> = db.with_conn(|conn| {
        conn.query_row(
            "SELECT data FROM theme_configurations WHERE short = ?1",
            params![DEFAULT_THEME],
            |r| r.get(0),
        )
        .optional()
    })?;
    if let Some(d) = existing {
        let trimmed = d.trim();
        if !trimmed.is_empty() && trimmed != "{}" {
            return Ok(());
        }
    }
    for legacy_short in ["lite-theme-default", "nezha"] {
        let legacy: Option<String> = db.with_conn(|conn| {
            conn.query_row(
                "SELECT data FROM theme_configurations WHERE short = ?1",
                params![legacy_short],
                |r| r.get(0),
            )
            .optional()
        })?;
        if let Some(data) = legacy {
            if serde_json::from_str::<Map<String, Value>>(&data).is_ok() {
                db.with_conn(|conn| {
                    conn.execute(
                        "INSERT INTO theme_configurations (short, data) VALUES (?1, ?2)
                         ON CONFLICT(short) DO UPDATE SET data = excluded.data",
                        params![DEFAULT_THEME, data],
                    )?;
                    Ok(())
                })?;
                return Ok(());
            }
        }
    }
    Ok(())
}

fn apply_managed_theme_defaults(
    db: &DbCore,
    raw_manifest: &str,
    tc_data: &mut Map<String, Value>,
) -> Result<(), String> {
    #[derive(serde::Deserialize)]
    struct ThemeDecl {
        #[serde(default)]
        configuration: ConfigDecl,
    }
    #[derive(serde::Deserialize, Default)]
    struct ConfigDecl {
        #[serde(default, rename = "type")]
        config_type: String,
        #[serde(default)]
        data: Value,
    }

    let Ok(decl) = serde_json::from_str::<ThemeDecl>(raw_manifest) else {
        return Ok(());
    };
    if decl.configuration.config_type != "managed" {
        return Ok(());
    }
    let Ok(items) = serde_json::from_value::<Vec<ManagedThemeConfigurationItem>>(decl.configuration.data)
    else {
        return Ok(());
    };

    for item in &items {
        if item.key.is_empty() || tc_data.contains_key(&item.key) {
            continue;
        }
        tc_data.insert(item.key.clone(), managed_default_value(item));
    }

    let has_nodes = items.iter().any(|i| i.item_type == "nodes");
    let has_tasks = items.iter().any(|i| i.item_type == "pingtasks");

    let live_nodes: HashSet<String> = if has_nodes {
        db.with_conn(|conn| {
            let mut st = conn.prepare("SELECT uuid FROM clients")?;
            let rows = st.query_map([], |r| r.get::<_, String>(0))?;
            let mut set = HashSet::new();
            for row in rows {
                set.insert(row?);
            }
            Ok(set)
        })?
    } else {
        HashSet::new()
    };

    let live_tasks: HashSet<u64> = if has_tasks {
        db.with_conn(|conn| {
            let mut st = conn.prepare("SELECT id FROM ping_tasks")?;
            let rows = st.query_map([], |r| r.get::<_, i64>(0))?;
            let mut set = HashSet::new();
            for row in rows {
                let id = row?;
                if id > 0 {
                    set.insert(id as u64);
                }
            }
            Ok(set)
        })?
    } else {
        HashSet::new()
    };

    for item in &items {
        if item.key.is_empty() {
            continue;
        }
        match item.item_type.as_str() {
            "nodes" => {
                let selected = parse_node_ids(tc_data.get(&item.key));
                let filtered: Vec<Value> = selected
                    .into_iter()
                    .filter(|id| live_nodes.contains(id))
                    .map(Value::String)
                    .collect();
                tc_data.insert(item.key.clone(), Value::Array(filtered));
            }
            "pingtasks" => {
                let selected = parse_ping_task_ids(tc_data.get(&item.key));
                let filtered: Vec<Value> = selected
                    .into_iter()
                    .filter(|id| live_tasks.contains(id))
                    .map(Value::from)
                    .collect();
                tc_data.insert(item.key.clone(), Value::Array(filtered));
            }
            _ => {}
        }
    }
    Ok(())
}

fn managed_default_value(item: &ManagedThemeConfigurationItem) -> Value {
    let val = &item.default;
    if item.item_type == "select"
        && (val.is_null() || val.as_str() == Some(""))
        && !item.options.is_empty()
    {
        if let Some(first) = item.options.split(',').next() {
            return Value::String(first.trim().to_string());
        }
    }
    if !val.is_null() {
        return match item.item_type.as_str() {
            "nodes" => Value::Array(
                parse_node_ids(Some(val))
                    .into_iter()
                    .map(Value::String)
                    .collect(),
            ),
            "pingtasks" => Value::Array(
                parse_ping_task_ids(Some(val))
                    .into_iter()
                    .map(Value::from)
                    .collect(),
            ),
            _ => val.clone(),
        };
    }
    match item.item_type.as_str() {
        "number" => json!(0),
        "switch" => json!(false),
        "nodes" | "pingtasks" => json!([]),
        _ => json!(""),
    }
}

fn parse_node_ids(val: Option<&Value>) -> Vec<String> {
    let Some(v) = val else {
        return Vec::new();
    };
    let arr: Vec<String> = if let Some(s) = v.as_str() {
        serde_json::from_str(s.trim()).unwrap_or_default()
    } else {
        serde_json::from_value(v.clone()).unwrap_or_default()
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in arr {
        let trimmed = item.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn parse_ping_task_ids(val: Option<&Value>) -> Vec<u64> {
    let Some(v) = val else {
        return Vec::new();
    };
    let arr: Vec<u64> = if let Some(s) = v.as_str() {
        serde_json::from_str(s.trim()).unwrap_or_default()
    } else {
        serde_json::from_value(v.clone()).unwrap_or_default()
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for id in arr {
        if id != 0 && seen.insert(id) {
            out.push(id);
        }
    }
    out
}

// Keep unused Path import clean if needed
#[allow(dead_code)]
fn _check_path(_: &Path) {}
