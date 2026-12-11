use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use rusqlite::params;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::database::dbcore::DbCore;
use crate::utils::log;

pub const ADMIN_DEFAULT_PAGE_SIZE: i64 = 20;
pub const ADMIN_DEFAULT_PAGE_SIZE_MIN: i64 = 5;
pub const ADMIN_DEFAULT_PAGE_SIZE_MAX: i64 = 100;
pub const DEFAULT_SITENAME: &str = "Lite-Plus";
pub const DEFAULT_SITE_DESCRIPTION: &str = "Lite-Plus";

pub const SITENAME_KEY: &str = "sitename";
pub const DESCRIPTION_KEY: &str = "description";
pub const ADMIN_DEFAULT_PAGE_SIZE_KEY: &str = "admin_default_page_size";
pub const REDUCE_MOTION_KEY: &str = "reduce_motion";
pub const AUTO_ORDER_NEW_CLIENTS_KEY: &str = "auto_order_new_clients_by_region";
pub const CORS_ORIGIN_CHECK_ENABLED_KEY: &str = "cors_origin_check_enabled";
pub const CORS_ALLOWED_ORIGINS_KEY: &str = "cors_allowed_origins";
pub const WS_ORIGIN_CHECK_ENABLED_KEY: &str = "ws_origin_check_enabled";
pub const WS_ALLOWED_ORIGINS_KEY: &str = "ws_allowed_origins";
pub const THEME_KEY: &str = "theme";
pub const PRIVATE_SITE_KEY: &str = "private_site";
pub const API_KEY_KEY: &str = "api_key";
pub const AUTO_DISCOVERY_KEY_KEY: &str = "auto_discovery_key";
pub const SCRIPT_DOMAIN_KEY: &str = "script_domain";
pub const SEND_IP_ADDR_TO_GUEST_KEY: &str = "send_ip_addr_to_guest";
pub const VISITOR_AUDIT_ENABLED_KEY: &str = "visitor_audit_enabled";
pub const LOW_RESOURCE_MODE_KEY: &str = "low_resource_mode";
pub const SITE_FACTORY_DEFAULTS_KEY: &str = "site_factory_defaults_v2";
pub const EULA_ACCEPTED_KEY: &str = "eula_accepted";
pub const BASE_SCRIPTS_URL_KEY: &str = "base_scripts_url";
pub const ALLOW_REMOTE_MANAGEMENT_KEY: &str = "allow_remote_management";
pub const ALLOW_MCP_KEY: &str = "allow_mcp";
pub const MCP_DEFAULT_DURATION_MIN_KEY: &str = "mcp_default_duration_minutes";
pub const MCP_MAX_DURATION_MIN_KEY: &str = "mcp_max_duration_minutes";
pub const MCP_MAX_CONCURRENCY_KEY: &str = "mcp_max_concurrency";
pub const SESSION_TTL_SECONDS_KEY: &str = "session_ttl_seconds";
pub const SESSION_TTL_CAPPED_KEY: &str = "session_ttl_capped_v1";
pub const GEO_IP_ENABLED_KEY: &str = "geo_ip_enabled";
pub const GEO_IP_PROVIDER_KEY: &str = "geo_ip_provider";
pub const OAUTH_ENABLED_KEY: &str = "o_auth_enabled";
pub const OAUTH_PROVIDER_KEY: &str = "o_auth_provider";
pub const DISABLE_PASSWORD_LOGIN_KEY: &str = "disable_password_login";
pub const CLOUDFLARE_TUNNEL_TOKEN_KEY: &str = "cloudflare_tunnel_token";
pub const HTTPS_ENABLED_KEY: &str = "https_enabled";
pub const HTTPS_LISTEN_KEY: &str = "https_listen";
pub const HTTPS_REDIRECT_HTTP_KEY: &str = "https_redirect_http";
pub const HTTPS_CERTIFICATE_PATH_KEY: &str = "https_certificate_path";
pub const HTTPS_PRIVATE_KEY_PATH_KEY: &str = "https_private_key_path";
pub const CUSTOM_HEAD_KEY: &str = "custom_head";
pub const CUSTOM_BODY_KEY: &str = "custom_body";
pub const NOTIFICATION_ENABLED_KEY: &str = "notification_enabled";
pub const NOTIFICATION_METHOD_KEY: &str = "notification_method";
pub const NOTIFICATION_ROUTES_KEY: &str = "notification_routes";
pub const NOTIFICATION_ROUTES_MIGRATED_KEY: &str = "notification_routes_migrated";
pub const NOTIFICATION_DIGEST_ENABLED_KEY: &str = "notification_digest_enabled";
pub const NOTIFICATION_DIGEST_SECONDS_KEY: &str = "notification_digest_seconds";
pub const NOTIFICATION_TEMPLATE_KEY: &str = "notification_template";
pub const EXPIRE_NOTIFICATION_ENABLED_KEY: &str = "expire_notification_enabled";
pub const EXPIRE_NOTIFICATION_LEAD_DAYS_KEY: &str = "expire_notification_lead_days";
pub const LOGIN_NOTIFICATION_KEY: &str = "login_notification";
pub const TRAFFIC_LIMIT_PERCENTAGE_KEY: &str = "traffic_limit_percentage";
pub const TRAFFIC_REMINDER_STEP_KEY: &str = "traffic_reminder_step";
pub const TRAFFIC_REPORT_TIME_KEY: &str = "traffic_report_time";
pub const OFFLINE_NOTIFICATION_DEFAULT_KEY: &str = "offline_notification_default";
pub const PING_LOSS_NOTIFICATION_DEFAULT_KEY: &str = "ping_loss_notification_default";
pub const LATENCY_ANOMALY_NOTIFICATION_DEFAULT_KEY: &str = "latency_anomaly_notification_default";
pub const TRAFFIC_REPORT_DEFAULT_KEY: &str = "traffic_report_default";
pub const XTERMJS_SETTINGS_KEY: &str = "xtermjs_settings";
pub const DASHBOARD_SETTINGS_KEY: &str = "dashboard_settings";
pub const THEME_MARKET_SOURCES_KEY: &str = "theme_market_sources";
pub const THEME_AUTO_UPDATE_ENABLED_KEY: &str = "theme_auto_update_enabled";
pub const THEME_AUTO_UPDATE_INTERVAL_HOURS_KEY: &str = "theme_auto_update_interval_hours";
pub const THEME_AUTO_UPDATE_NEXT_UNIX_KEY: &str = "theme_auto_update_next_unix";
pub const THEME_AUTO_UPDATE_LAST_UNIX_KEY: &str = "theme_auto_update_last_unix";
pub const THEME_AUTO_UPDATE_LAST_SUMMARY_KEY: &str = "theme_auto_update_last_summary";
pub const GITHUB_PROXY_KEY: &str = "github_proxy";

pub const METRIC_DB_DRIVER_KEY: &str = "metric_db_driver";
pub const METRIC_DB_DSN_KEY: &str = "metric_db_dsn";
pub const METRIC_TABLE_PREFIX_KEY: &str = "metric_table_prefix";
pub const METRIC_MAX_OPEN_CONNS_KEY: &str = "metric_max_open_conns";
pub const METRIC_MAX_IDLE_CONNS_KEY: &str = "metric_max_idle_conns";
pub const METRIC_DOWNSAMPLING_ENABLED_KEY: &str = "metric_downsampling_enabled";

pub const TEMPORY_SHARE_TOKEN_KEY: &str = "tempory_share_token";
pub const TEMPORY_SHARE_TOKEN_EXPIRE_AT_KEY: &str = "tempory_share_token_expire_at";

pub const THEME_AUTO_UPDATE_INTERVAL_MIN_HOURS: i64 = 1;
pub const THEME_AUTO_UPDATE_INTERVAL_MAX_HOURS: i64 = 24 * 30;
pub const THEME_AUTO_UPDATE_DEFAULT_INTERVAL_HOURS: i64 = 24;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    pub sitename: String,
    pub description: String,
    pub admin_default_page_size: i64,
    pub reduce_motion: bool,
    pub auto_order_new_clients_by_region: bool,
    pub cors_origin_check_enabled: bool,
    pub cors_allowed_origins: String,
    pub ws_origin_check_enabled: bool,
    pub ws_allowed_origins: String,
    pub theme: String,
    pub private_site: bool,
    pub api_key: String,
    pub script_domain: String,
    pub send_ip_addr_to_guest: bool,
    pub visitor_audit_enabled: bool,
    pub eula_accepted: bool,
    pub base_scripts_url: String,
    pub allow_remote_management: bool,
    pub allow_mcp: bool,
    pub mcp_default_duration_minutes: i64,
    pub mcp_max_duration_minutes: i64,
    pub mcp_max_concurrency: i64,
    pub session_ttl_seconds: i64,
    pub geo_ip_enabled: bool,
    pub geo_ip_provider: String,
    pub o_auth_enabled: bool,
    pub o_auth_provider: String,
    pub disable_password_login: bool,
    pub cloudflare_tunnel_token: String,
    pub https_enabled: bool,
    pub https_listen: String,
    pub https_redirect_http: bool,
    pub https_certificate_path: String,
    pub https_private_key_path: String,
    pub custom_head: String,
    pub custom_body: String,
    pub notification_enabled: bool,
    pub notification_method: String,
    pub notification_template: String,
    pub expire_notification_enabled: bool,
    pub expire_notification_lead_days: i64,
    pub login_notification: bool,
    pub traffic_limit_percentage: f64,
    pub traffic_reminder_step: f64,
    pub traffic_report_time: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            sitename: DEFAULT_SITENAME.to_string(),
            description: DEFAULT_SITE_DESCRIPTION.to_string(),
            admin_default_page_size: ADMIN_DEFAULT_PAGE_SIZE,
            reduce_motion: false,
            auto_order_new_clients_by_region: false,
            cors_origin_check_enabled: true,
            cors_allowed_origins: String::new(),
            ws_origin_check_enabled: true,
            ws_allowed_origins: String::new(),
            theme: "lite-theme".to_string(),
            private_site: false,
            api_key: String::new(),
            script_domain: String::new(),
            send_ip_addr_to_guest: false,
            visitor_audit_enabled: false,
            eula_accepted: false,
            base_scripts_url: String::new(),
            allow_remote_management: false,
            allow_mcp: false,
            mcp_default_duration_minutes: 30,
            mcp_max_duration_minutes: 1440,
            mcp_max_concurrency: 4,
            session_ttl_seconds: 86400,
            geo_ip_enabled: true,
            geo_ip_provider: "ipinfo".to_string(),
            o_auth_enabled: false,
            o_auth_provider: "github".to_string(),
            disable_password_login: false,
            cloudflare_tunnel_token: String::new(),
            https_enabled: false,
            https_listen: ":37888".to_string(),
            https_redirect_http: false,
            https_certificate_path: "./data/tls/server.crt".to_string(),
            https_private_key_path: "./data/tls/server.key".to_string(),
            custom_head: String::new(),
            custom_body: String::new(),
            notification_enabled: true,
            notification_method: "none".to_string(),
            notification_template: "{{emoji}}{{emoji}}{{emoji}}\nEvent: {{event}}\nClients: {{client}}\nMessage: {{message}}\nTime: {{time}}".to_string(),
            expire_notification_enabled: true,
            expire_notification_lead_days: 7,
            login_notification: true,
            traffic_limit_percentage: 80.0,
            traffic_reminder_step: 5.0,
            traffic_report_time: "00:00".to_string(),
        }
    }
}

pub fn default_settings_map() -> Map<String, Value> {
    match serde_json::to_value(Settings::default()) {
        Ok(Value::Object(m)) => m,
        _ => Map::new(),
    }
}

#[derive(Debug, Clone)]
pub struct ConfigEvent {
    pub old: HashMap<String, Value>,
    pub new: HashMap<String, Value>,
}

impl ConfigEvent {
    pub fn is_changed(&self, key: &str) -> bool {
        match (self.old.get(key), self.new.get(key)) {
            (None, None) => false,
            (Some(a), Some(b)) => a != b,
            _ => true,
        }
    }

    pub fn get_changed_as<T: DeserializeOwned>(&self, key: &str) -> Option<T> {
        if !self.is_changed(key) {
            return None;
        }
        let val = self.new.get(key).or_else(|| self.old.get(key))?;
        serde_json::from_value(val.clone()).ok()
    }
}

pub type ConfigSubscriber = Arc<dyn Fn(&ConfigEvent) + Send + Sync>;

#[derive(Default)]
struct CacheState {
    gen: u64,
    loaded: bool,
    items: HashMap<String, String>,
}

pub struct ConfigStore {
    db: Arc<DbCore>,
    cache: RwLock<CacheState>,
    subscribers: RwLock<Vec<ConfigSubscriber>>,
}

impl ConfigStore {
    pub fn new(db: Arc<DbCore>) -> Self {
        Self {
            db,
            cache: RwLock::new(CacheState::default()),
            subscribers: RwLock::new(Vec::new()),
        }
    }

    pub fn invalidate_cache(&self) {
        let mut g = self.cache.write().unwrap();
        g.gen = g.gen.wrapping_add(1);
        g.loaded = false;
        g.items.clear();
    }

    pub fn cache_generation(&self) -> u64 {
        self.cache.read().unwrap().gen
    }

    pub fn subscribe(&self, sub: ConfigSubscriber) {
        self.subscribers.write().unwrap().push(sub);
    }

    fn ensure_loaded(&self) -> Result<(), String> {
        {
            let g = self.cache.read().unwrap();
            if g.loaded {
                return Ok(());
            }
        }
        let mut g = self.cache.write().unwrap();
        if g.loaded {
            return Ok(());
        }
        let fresh = self.db.with_conn(|conn| {
            let mut stmt = conn.prepare("SELECT key, value FROM configs")?;
            let rows = stmt.query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?.unwrap_or_default()))
            })?;
            let mut map = HashMap::new();
            for row in rows {
                let (k, v) = row?;
                map.insert(k, v);
            }
            Ok(map)
        })?;
        g.items = fresh;
        g.loaded = true;
        Ok(())
    }

    pub fn has_key(&self, key: &str) -> Result<bool, String> {
        self.ensure_loaded()?;
        Ok(self.cache.read().unwrap().items.contains_key(key))
    }

    pub fn get_raw(&self, key: &str) -> Result<Option<String>, String> {
        self.ensure_loaded()?;
        Ok(self.cache.read().unwrap().items.get(key).cloned())
    }

    pub fn get_value(&self, key: &str) -> Result<Option<Value>, String> {
        match self.get_raw(key)? {
            Some(raw) => serde_json::from_str(&raw)
                .map(Some)
                .map_err(|e| format!("unmarshal config {key}: {e}")),
            None => Ok(None),
        }
    }

    pub fn get_as<T: DeserializeOwned + Serialize>(&self, key: &str, default: Option<T>) -> Result<T, String> {
        if let Some(raw) = self.get_raw(key)? {
            if let Ok(v) = serde_json::from_str::<T>(&raw) {
                return Ok(v);
            }
            if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                if let Ok(coerced) = coerce_value::<T>(&val) {
                    return Ok(coerced);
                }
            }
        }
        if let Some(def) = default {
            self.set(key, &def)?;
            return Ok(def);
        }
        Err(format!("config key not found: {key}"))
    }

    pub fn get_bool(&self, key: &str, default: bool) -> bool {
        self.get_as::<bool>(key, Some(default)).unwrap_or(default)
    }

    pub fn get_bool_no_write(&self, key: &str, default: bool) -> bool {
        self.get_value(key)
            .ok()
            .flatten()
            .and_then(|v| match v {
                Value::Bool(b) => Some(b),
                Value::String(s) => s.trim().parse::<bool>().ok(),
                _ => None,
            })
            .unwrap_or(default)
    }

    pub fn get_string(&self, key: &str, default: &str) -> String {
        self.get_as::<String>(key, Some(default.to_string()))
            .unwrap_or_else(|_| default.to_string())
    }

    pub fn get_string_no_write(&self, key: &str, default: &str) -> String {
        self.get_value(key)
            .ok()
            .flatten()
            .and_then(|v| v.as_str().map(ToString::to_string))
            .unwrap_or_else(|| default.to_string())
    }

    pub fn get_i64(&self, key: &str, default: i64) -> i64 {
        self.get_as::<i64>(key, Some(default)).unwrap_or(default)
    }

    pub fn get_i64_no_write(&self, key: &str, default: i64) -> i64 {
        self.get_value(key)
            .ok()
            .flatten()
            .and_then(|v| {
                v.as_i64()
                    .or_else(|| v.as_f64().map(|f| f as i64))
                    .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
            })
            .unwrap_or(default)
    }

    pub fn get_all(&self) -> Result<Map<String, Value>, String> {
        self.ensure_loaded()?;
        let snapshot = self.cache.read().unwrap().items.clone();
        let mut out = Map::new();
        for (k, raw) in snapshot {
            if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
                out.insert(k, parsed);
            }
        }
        Ok(out)
    }

    pub fn get_many(&self, defaults: &Map<String, Value>) -> Result<Map<String, Value>, String> {
        self.ensure_loaded()?;
        let (gen, raw_items) = {
            let g = self.cache.read().unwrap();
            let mut m = HashMap::new();
            for k in defaults.keys() {
                if let Some(v) = g.items.get(k) {
                    m.insert(k.clone(), v.clone());
                }
            }
            (g.gen, m)
        };

        let mut result = Map::new();
        let mut to_insert: Vec<(String, String)> = Vec::new();
        for (k, def) in defaults {
            if let Some(raw) = raw_items.get(k) {
                if let Ok(parsed) = serde_json::from_str::<Value>(raw) {
                    result.insert(k.clone(), parsed);
                    continue;
                }
            }
            if !def.is_null() {
                result.insert(k.clone(), def.clone());
                if let Ok(serialized) = serde_json::to_string(def) {
                    to_insert.push((k.clone(), serialized));
                }
            }
        }

        if !to_insert.is_empty() {
            self.db.with_conn_mut(|conn| {
                let tx = conn.transaction()?;
                for (k, v) in &to_insert {
                    tx.execute(
                        "INSERT OR IGNORE INTO configs (key, value) VALUES (?1, ?2)",
                        params![k, v],
                    )?;
                }
                tx.commit()
            })?;
            let mut g = self.cache.write().unwrap();
            if g.loaded && g.gen == gen {
                g.gen = g.gen.wrapping_add(1);
                for (k, v) in to_insert {
                    g.items.entry(k).or_insert(v);
                }
            }
        }

        Ok(result)
    }

    pub fn get_settings(&self) -> Result<Settings, String> {
        let defaults = default_settings_map();
        let merged = self.get_many(&defaults)?;
        let mut base = defaults;
        for (k, v) in merged {
            let Some(default_val) = base.get(&k) else {
                continue;
            };
            if let Some(coerced) = coerce_setting_value(&v, default_val) {
                base.insert(k, coerced);
            } else {
                log::warn(
                    "config",
                    &format!("ignoring invalid setting value for {k:?}; keeping default"),
                );
            }
        }
        serde_json::from_value(Value::Object(base))
            .map_err(|e| format!("decode settings: {e}"))
    }

    pub fn set<T: Serialize>(&self, key: &str, value: &T) -> Result<(), String> {
        let v = serde_json::to_value(value).map_err(|e| format!("marshal {key}: {e}"))?;
        let mut map = Map::new();
        map.insert(key.to_string(), v);
        self.set_many(&map)
    }

    pub fn set_many(&self, entries: &Map<String, Value>) -> Result<(), String> {
        if entries.is_empty() {
            return Ok(());
        }
        self.ensure_loaded()?;

        let mut serialized: Vec<(String, String, Value)> = Vec::with_capacity(entries.len());
        for (k, v) in entries {
            let s = serde_json::to_string(v).map_err(|e| format!("marshal key {k}: {e}"))?;
            serialized.push((k.clone(), s, v.clone()));
        }

        let mut old_map = HashMap::new();
        {
            let g = self.cache.read().unwrap();
            for (k, _, _) in &serialized {
                if let Some(raw) = g.items.get(k) {
                    if let Ok(parsed) = serde_json::from_str::<Value>(raw) {
                        old_map.insert(k.clone(), parsed);
                    }
                }
            }
        }

        self.db.with_conn_mut(|conn| {
            let tx = conn.transaction()?;
            for (k, s, _) in &serialized {
                tx.execute(
                    "INSERT INTO configs (key, value) VALUES (?1, ?2)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![k, s],
                )?;
            }
            tx.commit()
        })?;

        let mut new_map = HashMap::new();
        {
            let mut g = self.cache.write().unwrap();
            g.gen = g.gen.wrapping_add(1);
            for (k, s, v) in serialized {
                if g.loaded {
                    g.items.insert(k.clone(), s);
                }
                new_map.insert(k, v);
            }
        }

        let event = ConfigEvent {
            old: old_map,
            new: new_map,
        };
        let subs = self.subscribers.read().unwrap().clone();
        for sub in subs {
            if let Err(err) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                sub(&event);
            })) {
                log::error("reload", &format!("config reload handler panicked: {err:?}"));
            }
        }
        Ok(())
    }

    pub fn preserve_legacy_https_listen(&self) -> Result<(), String> {
        if !self.db.existed_at_startup {
            return Ok(());
        }
        if self.has_key(HTTPS_LISTEN_KEY)? {
            return Ok(());
        }
        self.set(HTTPS_LISTEN_KEY, &":36888")
    }

    pub fn normalize_startup_settings(&self) -> Result<(), String> {
        let mut updates = Map::new();
        updates.insert(LOW_RESOURCE_MODE_KEY.to_string(), json!(false));
        updates.insert(METRIC_DOWNSAMPLING_ENABLED_KEY.to_string(), json!(true));
        updates.insert(REDUCE_MOTION_KEY.to_string(), json!(false));

        let all = self.get_all()?;
        let migrated = all
            .get(SITE_FACTORY_DEFAULTS_KEY)
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !migrated {
            if let Some(ps) = all
                .get(ADMIN_DEFAULT_PAGE_SIZE_KEY)
                .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))
            {
                if ps == 10 {
                    updates.insert(
                        ADMIN_DEFAULT_PAGE_SIZE_KEY.to_string(),
                        json!(ADMIN_DEFAULT_PAGE_SIZE),
                    );
                }
            }
            updates.insert(SITE_FACTORY_DEFAULTS_KEY.to_string(), json!(true));
        }

        if !all.contains_key(ALLOW_REMOTE_MANAGEMENT_KEY) && all.contains_key(SITENAME_KEY) {
            updates.insert(ALLOW_REMOTE_MANAGEMENT_KEY.to_string(), json!(true));
        }

        self.set_many(&updates)
    }
}

fn coerce_setting_value(actual: &Value, expected_default: &Value) -> Option<Value> {
    match expected_default {
        Value::Bool(_) => match actual {
            Value::Bool(b) => Some(Value::Bool(*b)),
            Value::String(s) => s.trim().parse::<bool>().ok().map(Value::Bool),
            _ => None,
        },
        Value::Number(def_n) if def_n.is_i64() || def_n.is_u64() => {
            if let Some(i) = actual.as_i64() {
                Some(Value::from(i))
            } else if let Some(u) = actual.as_u64().and_then(|u| i64::try_from(u).ok()) {
                Some(Value::from(u))
            } else if let Some(f) = actual.as_f64() {
                if f.is_finite() && f.fract() == 0.0 && f >= (i64::MIN as f64) && f <= (i64::MAX as f64) {
                    Some(Value::from(f as i64))
                } else {
                    None
                }
            } else if let Some(s) = actual.as_str() {
                s.trim().parse::<i64>().ok().map(Value::from)
            } else {
                None
            }
        }
        Value::Number(_) => {
            let f = actual
                .as_f64()
                .or_else(|| actual.as_str().and_then(|s| s.trim().parse::<f64>().ok()))?;
            if f.is_finite() {
                serde_json::Number::from_f64(f).map(Value::Number)
            } else {
                None
            }
        }
        Value::String(_) => actual.as_str().map(|s| Value::String(s.to_string())),
        Value::Array(_) => actual.is_array().then(|| actual.clone()),
        Value::Object(_) => actual.is_object().then(|| actual.clone()),
        Value::Null => Some(actual.clone()),
    }
}

fn coerce_value<T: DeserializeOwned>(val: &Value) -> Result<T, serde_json::Error> {
    if let Some(f) = val.as_f64() {
        if f.is_finite() && f.fract() == 0.0 {
            if let Ok(v) = serde_json::from_value(Value::from(f as i64)) {
                return Ok(v);
            }
        }
    }
    serde_json::from_value(val.clone())
}
