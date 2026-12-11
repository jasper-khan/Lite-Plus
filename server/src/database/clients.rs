use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::database::config::{self, ConfigStore};
use crate::database::dbcore::{format_db_time, parse_db_time, parse_db_time_opt, DbCore};
use crate::database::models::{Client, ClientDeploymentProfileRow, METRIC_CLEANUP_ENTITY};
use crate::protocol::v2::{ConfigParams, ConfigResultParams, Report};
use crate::utils::{expiry, random, trafficreset};

pub const ERR_EXPIRY_ALREADY_CHANGED: &str = "expired_at has already changed";
const CLIENT_LIST_CACHE_TTL: Duration = Duration::from_secs(60);
const CLIENT_TOKEN_CACHE_TTL: Duration = Duration::from_secs(300);
const CLIENT_TOKEN_CACHE_MAX_ITEMS: usize = 4096;
const DEFAULT_REPORT_INTERVAL: f64 = 3.0;
const DEPLOYMENT_DELIVERY_ERROR_LIMIT: usize = 512;

pub const DEPLOYMENT_DELIVERY_SAVED: &str = "saved";
pub const DEPLOYMENT_DELIVERY_SENT: &str = "sent";
pub const DEPLOYMENT_DELIVERY_APPLIED: &str = "applied";
pub const DEPLOYMENT_DELIVERY_FAILED: &str = "failed";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DeploymentDeliveryState {
    pub revision: u64,
    pub status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    pub saved_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default)]
pub struct ClientDispatch {
    pub runtime_changed: bool,
    pub has_profile: bool,
    pub config: ConfigParams,
    pub delivery: DeploymentDeliveryState,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct DeploymentProfile {
    pub platform: String,
    pub disable_auto_update: bool,
    pub ignore_unsafe_cert: bool,
    pub get_ip_addr_from_nic: bool,
    pub memory_include_cache: bool,
    pub enable_gpu: bool,
    pub enable_remote_control: bool,
    pub enable_ghproxy: bool,
    pub ghproxy: String,
    pub enable_custom_dir: bool,
    pub dir: String,
    pub enable_custom_service_name: bool,
    pub service_name: String,
    pub enable_include_nics: bool,
    pub include_nics: String,
    pub enable_exclude_nics: bool,
    pub exclude_nics: String,
    pub enable_include_mountpoints: bool,
    pub include_mountpoints: String,
    pub enable_interval: bool,
    pub interval: f64,
    pub enable_month_rotate: bool,
    pub month_rotate: i32,
    pub month_rotate_time: String,
    pub month_rotate_timezone: String,
}

impl<'de> Deserialize<'de> for DeploymentProfile {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Value::deserialize(deserializer)?;
        let obj = raw
            .as_object()
            .ok_or_else(|| serde::de::Error::custom("deployment profile must be a JSON object"))?;
        let has_new = obj.contains_key("enable_remote_control");
        let has_old = obj.contains_key("disable_web_ssh");
        if has_new && has_old {
            return Err(serde::de::Error::custom(
                "config conflict: enable_remote_control and disable_web_ssh cannot both be set",
            ));
        }

        #[derive(Deserialize, Default)]
        #[serde(default)]
        struct RawProfile {
            platform: String,
            disable_auto_update: bool,
            ignore_unsafe_cert: bool,
            get_ip_addr_from_nic: bool,
            memory_include_cache: bool,
            enable_gpu: bool,
            enable_remote_control: bool,
            disable_web_ssh: Option<bool>,
            enable_ghproxy: bool,
            ghproxy: String,
            enable_custom_dir: bool,
            dir: String,
            enable_custom_service_name: bool,
            service_name: String,
            enable_include_nics: bool,
            include_nics: String,
            enable_exclude_nics: bool,
            exclude_nics: String,
            enable_include_mountpoints: bool,
            include_mountpoints: String,
            enable_interval: bool,
            interval: f64,
            enable_month_rotate: bool,
            month_rotate: i32,
            month_rotate_time: String,
            month_rotate_timezone: String,
        }

        let r: RawProfile = serde_json::from_value(raw).map_err(serde::de::Error::custom)?;
        let enable_remote_control = if !has_new && has_old {
            !r.disable_web_ssh.unwrap_or(false)
        } else {
            r.enable_remote_control
        };

        Ok(DeploymentProfile {
            platform: r.platform,
            disable_auto_update: r.disable_auto_update,
            ignore_unsafe_cert: r.ignore_unsafe_cert,
            get_ip_addr_from_nic: r.get_ip_addr_from_nic,
            memory_include_cache: r.memory_include_cache,
            enable_gpu: r.enable_gpu,
            enable_remote_control,
            enable_ghproxy: r.enable_ghproxy,
            ghproxy: r.ghproxy,
            enable_custom_dir: r.enable_custom_dir,
            dir: r.dir,
            enable_custom_service_name: r.enable_custom_service_name,
            service_name: r.service_name,
            enable_include_nics: r.enable_include_nics,
            include_nics: r.include_nics,
            enable_exclude_nics: r.enable_exclude_nics,
            exclude_nics: r.exclude_nics,
            enable_include_mountpoints: r.enable_include_mountpoints,
            include_mountpoints: r.include_mountpoints,
            enable_interval: r.enable_interval,
            interval: r.interval,
            enable_month_rotate: r.enable_month_rotate,
            month_rotate: r.month_rotate,
            month_rotate_time: r.month_rotate_time,
            month_rotate_timezone: r.month_rotate_timezone,
        })
    }
}

impl DeploymentProfile {
    pub fn runtime_config(&self) -> ConfigParams {
        let interval = if self.enable_interval {
            self.interval
        } else {
            DEFAULT_REPORT_INTERVAL
        };
        let month_rotate = if self.enable_month_rotate {
            self.month_rotate
        } else {
            0
        };
        let clock = if self.month_rotate_time.is_empty() {
            trafficreset::DEFAULT_TIME.to_string()
        } else {
            self.month_rotate_time.clone()
        };
        let timezone = if self.month_rotate_timezone.is_empty() {
            trafficreset::DEFAULT_TIMEZONE.to_string()
        } else {
            self.month_rotate_timezone.clone()
        };
        let include_nics = if self.enable_include_nics {
            self.include_nics.clone()
        } else {
            String::new()
        };
        let exclude_nics = if self.enable_exclude_nics {
            self.exclude_nics.clone()
        } else {
            String::new()
        };
        let include_mountpoints = if self.enable_include_mountpoints {
            self.include_mountpoints.clone()
        } else {
            String::new()
        };
        ConfigParams {
            revision: 0,
            month_rotate: Some(month_rotate),
            month_rotate_time: Some(clock),
            month_rotate_timezone: Some(timezone),
            interval: Some(interval),
            include_nics: Some(include_nics),
            exclude_nics: Some(exclude_nics),
            include_mountpoints: Some(include_mountpoints),
            memory_include_cache: Some(self.memory_include_cache),
            enable_gpu: Some(self.enable_gpu),
        }
    }
}

#[derive(Default)]
struct BasicInfoCache {
    gen: u64,
    stored_at: Option<Instant>,
    clients: Vec<Client>,
    valid: bool,
}

#[derive(Default)]
struct TokenUuidCache {
    gen: u64,
    tokens: HashMap<String, (String, Instant)>,
}

#[derive(Default)]
struct CapabilitySeen {
    mcp: HashMap<String, (bool, i32)>,
    firewall: HashMap<String, (bool, i32)>,
    protection: HashMap<String, (bool, i32)>,
}

pub struct ClientService {
    db: Arc<DbCore>,
    config: Arc<ConfigStore>,
    basic_cache: RwLock<BasicInfoCache>,
    token_cache: RwLock<TokenUuidCache>,
    cache_seq: AtomicU64,
    cap_seen: Mutex<CapabilitySeen>,
}

impl ClientService {
    pub fn new(db: Arc<DbCore>, config: Arc<ConfigStore>) -> Self {
        Self {
            db,
            config,
            basic_cache: RwLock::new(BasicInfoCache::default()),
            token_cache: RwLock::new(TokenUuidCache::default()),
            cache_seq: AtomicU64::new(1),
            cap_seen: Mutex::new(CapabilitySeen::default()),
        }
    }

    pub fn cache_generation(&self) -> u64 {
        self.cache_seq.load(Ordering::Acquire)
    }

    pub fn invalidate_cache(&self) {
        self.cache_seq.fetch_add(1, Ordering::AcqRel);
        {
            let mut g = self.basic_cache.write().unwrap();
            g.gen = g.gen.wrapping_add(1);
            g.valid = false;
            g.clients.clear();
        }
        {
            let mut g = self.token_cache.write().unwrap();
            g.gen = g.gen.wrapping_add(1);
            g.tokens.clear();
        }
    }

    fn patch_cached_client<F: FnOnce(&mut Client)>(&self, uuid: &str, f: F) {
        self.cache_seq.fetch_add(1, Ordering::AcqRel);
        let now = Instant::now();
        let mut g = self.basic_cache.write().unwrap();
        if !g.valid
            || g.stored_at
                .map(|t| now.duration_since(t) >= CLIENT_LIST_CACHE_TTL)
                .unwrap_or(true)
        {
            g.gen = g.gen.wrapping_add(1);
            g.valid = false;
            g.clients.clear();
            return;
        }
        for c in &mut g.clients {
            if c.uuid == uuid {
                f(c);
                g.gen = g.gen.wrapping_add(1);
                return;
            }
        }
        g.gen = g.gen.wrapping_add(1);
        g.valid = false;
        g.clients.clear();
    }

    pub fn get_client_uuid_by_token(&self, token: &str) -> Result<Option<String>, String> {
        if token.is_empty() {
            return Ok(None);
        }
        let now_inst = Instant::now();
        let gen = {
            let g = self.token_cache.read().unwrap();
            if let Some((uuid, exp)) = g.tokens.get(token) {
                if now_inst < *exp {
                    return Ok(Some(uuid.clone()));
                }
            }
            g.gen
        };
        let now = Utc::now();
        let now_str = format_db_time(now);
        let found: Option<(String, String, String)> = self.db.with_conn(|conn| {
            conn.query_row(
                "SELECT uuid, token, previous_token FROM clients
                 WHERE token = ?1 OR (previous_token = ?1 AND previous_token != '' AND previous_token_expires_at > ?2)
                 LIMIT 1",
                params![token, now_str],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    ))
                },
            )
            .optional()
        })?;

        let Some((uuid, active_token, prev_token)) = found else {
            return Ok(None);
        };
        if active_token == token {
            if !prev_token.is_empty() {
                self.db.with_conn(|conn| {
                    conn.execute(
                        "UPDATE clients SET previous_token = '', previous_token_expires_at = NULL WHERE uuid = ?1 AND token = ?2",
                        params![uuid, token],
                    )?;
                    Ok(())
                })?;
                self.invalidate_cache();
            } else {
                let mut g = self.token_cache.write().unwrap();
                if g.gen == gen {
                    if g.tokens.len() >= CLIENT_TOKEN_CACHE_MAX_ITEMS {
                        g.tokens.retain(|_, (_, exp)| now_inst < *exp);
                        if g.tokens.len() >= CLIENT_TOKEN_CACHE_MAX_ITEMS {
                            g.tokens.clear();
                        }
                    }
                    g.tokens
                        .insert(token.to_string(), (uuid.clone(), now_inst + CLIENT_TOKEN_CACHE_TTL));
                }
            }
        }
        Ok(Some(uuid))
    }

    pub fn create_client(&self, name: &str) -> Result<(String, String), String> {
        let client_uuid = Uuid::new_v4().to_string();
        let token = random::generate_token();
        let final_name = if name.is_empty() {
            format!("client_{}", &client_uuid[..8])
        } else {
            name.to_string()
        };
        let now = format_db_time(Utc::now());
        self.db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO clients (
                    uuid, token, name, traffic_limit_type, expiry_timezone,
                    traffic_reset_time, traffic_reset_timezone, currency, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, 'sum', 'Asia/Shanghai', '00:00:00', 'Asia/Shanghai', '$', ?4, ?4)",
                params![client_uuid, token, final_name, now],
            )?;
            Ok(())
        })?;
        self.invalidate_cache();
        Ok((client_uuid, token))
    }

    pub fn get_client_by_uuid(&self, uuid: &str) -> Result<Option<Client>, String> {
        let mut client = self.db.with_conn(|conn| {
            conn.query_row(
                &format!("SELECT {CLIENT_COLUMNS} FROM clients WHERE uuid = ?1 LIMIT 1"),
                params![uuid],
                scan_client_row,
            )
            .optional()
        })?;
        if let Some(ref mut c) = client {
            apply_client_display_fields(c, Utc::now());
        }
        Ok(client)
    }

    pub fn display_name(&self, uuid: &str) -> String {
        let trimmed = uuid.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        let name = self
            .db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT name FROM clients WHERE uuid = ?1 LIMIT 1",
                    params![trimmed],
                    |r| r.get::<_, Option<String>>(0),
                )
                .optional()
            })
            .ok()
            .flatten()
            .flatten()
            .unwrap_or_default();
        let t = name.trim();
        if t.is_empty() {
            trimmed.to_string()
        } else {
            t.to_string()
        }
    }

    pub fn get_client_token_by_uuid(&self, uuid: &str) -> Result<Option<String>, String> {
        self.db.with_conn(|conn| {
            conn.query_row(
                "SELECT token FROM clients WHERE uuid = ?1 LIMIT 1",
                params![uuid],
                |r| r.get::<_, String>(0),
            )
            .optional()
        })
    }

    pub fn rotate_client_token(
        &self,
        uuid: &str,
        grace_period: Duration,
    ) -> Result<(String, DateTime<Utc>), String> {
        if grace_period.is_zero() {
            return Err("token grace period must be positive".to_string());
        }
        let now = Utc::now();
        let prev_exp = now
            + chrono::Duration::from_std(grace_period)
                .map_err(|_| "invalid grace period".to_string())?;
        let new_token = random::generate_token();
        let now_str = format_db_time(now);
        let prev_exp_str = format_db_time(prev_exp);

        let res: Result<(), String> = self.db.with_conn_mut(|conn| {
            let tx = conn.transaction()?;
            let row: Option<(String, String, Option<String>)> = tx
                .query_row(
                    "SELECT token, previous_token, previous_token_expires_at FROM clients WHERE uuid = ?1 LIMIT 1",
                    params![uuid],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                            r.get::<_, Option<String>>(2)?,
                        ))
                    },
                )
                .optional()?;
            let Some((cur_token, prev_tok, prev_exp_raw)) = row else {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            };
            if !prev_tok.is_empty() {
                if let Some(exp_dt) = parse_db_time_opt(prev_exp_raw) {
                    if exp_dt > now {
                        return Err(rusqlite::Error::ToSqlConversionFailure(Box::new(
                            std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                "Token 重置仍在过渡期内，请先使用新 Token 重新部署 Agent；新 Token 首次成功连接后才能再次重置",
                            ),
                        )));
                    }
                }
            }
            tx.execute(
                "UPDATE clients SET token = ?1, previous_token = ?2, previous_token_expires_at = ?3, updated_at = ?4 WHERE uuid = ?5",
                params![new_token, cur_token, prev_exp_str, now_str, uuid],
            )?;
            tx.commit()?;
            Ok(())
        });

        match res {
            Ok(()) => {
                self.invalidate_cache();
                Ok((new_token, prev_exp))
            }
            Err(e) => Err(e),
        }
    }

    pub fn get_all_client_basic_info(&self) -> Result<Vec<Client>, String> {
        let now_inst = Instant::now();
        let gen = {
            let g = self.basic_cache.read().unwrap();
            if g.valid
                && g.stored_at
                    .map(|t| now_inst.duration_since(t) < CLIENT_LIST_CACHE_TTL)
                    .unwrap_or(false)
            {
                return Ok(g.clients.clone());
            }
            g.gen
        };

        let list = self.load_all_clients_from_db()?;
        {
            let mut g = self.basic_cache.write().unwrap();
            if g.gen == gen {
                g.clients = list.clone();
                g.stored_at = Some(now_inst);
                g.valid = true;
            }
        }
        Ok(list)
    }

    pub fn get_client_basic_info_by_uuids(&self, uuids: &[String]) -> Result<Vec<Client>, String> {
        if uuids.is_empty() {
            return Ok(Vec::new());
        }
        let set: HashSet<&str> = uuids.iter().map(String::as_str).collect();
        let all = self.get_all_client_basic_info()?;
        Ok(all.into_iter().filter(|c| set.contains(c.uuid.as_str())).collect())
    }

    fn load_all_clients_from_db(&self) -> Result<Vec<Client>, String> {
        let now = Utc::now();
        self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {CLIENT_COLUMNS} FROM clients ORDER BY weight ASC, created_at ASC, uuid ASC"
            ))?;
            let rows = stmt.query_map([], scan_client_row)?;
            let mut list = Vec::new();
            for r in rows {
                let mut c = r?;
                apply_client_display_fields(&mut c, now);
                list.push(c);
            }
            apply_client_deployment_statuses(conn, &mut list)?;
            Ok(list)
        })
    }

    pub fn update_client_order(&self, order: &HashMap<String, i32>) -> Result<(), String> {
        self.db.with_conn_mut(|conn| {
            let tx = conn.transaction()?;
            for (uuid, weight) in order {
                tx.execute(
                    "UPDATE clients SET weight = ?1 WHERE uuid = ?2",
                    params![weight, uuid],
                )?;
            }
            tx.commit()
        })?;
        self.invalidate_cache();
        Ok(())
    }

    pub fn delete_client_db(&self, client_uuid: &str) -> Result<bool, String> {
        let mut ping_tasks_changed = false;
        let now = format_db_time(Utc::now());
        let res = self.db.with_conn_mut(|conn| {
            let tx = conn.transaction()?;
            let count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM clients WHERE uuid = ?1",
                params![client_uuid],
                |r| r.get(0),
            )?;
            if count == 0 {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            }

            // Enqueue metric cleanup inside same transaction
            tx.execute(
                "INSERT OR IGNORE INTO metric_cleanup_jobs (kind, entity_id, task_id, client, attempts, last_error, created_at, updated_at)
                 VALUES (?1, ?2, 0, '', 0, '', ?3, ?3)",
                params![METRIC_CLEANUP_ENTITY, client_uuid, now],
            )?;

            // Clean return route tasks & associated rows
            let mut rr_ids: Vec<i64> = Vec::new();
            {
                let mut stmt = tx.prepare("SELECT id FROM return_route_tasks WHERE client = ?1")?;
                let rows = stmt.query_map(params![client_uuid], |r| r.get::<_, i64>(0))?;
                for r in rows {
                    rr_ids.push(r?);
                }
            }
            for id in rr_ids {
                tx.execute("DELETE FROM return_route_events WHERE task_id = ?1", params![id])?;
                tx.execute("DELETE FROM return_route_statuses WHERE task_id = ?1", params![id])?;
                tx.execute("DELETE FROM return_route_probe_samples WHERE task_id = ?1", params![id])?;
                tx.execute("DELETE FROM return_route_tasks WHERE id = ?1", params![id])?;
            }
            tx.execute(
                "DELETE FROM return_route_reachability_statuses WHERE client = ?1",
                params![client_uuid],
            )?;

            // Clean client-owned tables
            for table in [
                "load_notification_states",
                "offline_notifications",
                "traffic_report_notifications",
                "traffic_daily_ledgers",
                "traffic_cycle_first_days",
                "traffic_calibration_adjustments",
                "ping_loss_notifications",
                "task_results",
                "client_deployment_profiles",
                "client_firewall_intents",
                "client_protection_configs",
                "protection_group_members",
                "protection_group_leaves",
                "protection_upgrade_ops",
            ] {
                tx.execute(&format!("DELETE FROM {table} WHERE client = ?1"), params![client_uuid])?;
            }
            tx.execute(
                "DELETE FROM protection_bans WHERE source_node = ?1",
                params![client_uuid],
            )?;
            // Close open billing price versions
            tx.execute(
                "UPDATE billing_price_versions SET effective_to = ?1 WHERE client = ?2 AND effective_to IS NULL",
                params![now, client_uuid],
            )?;
            // Clean all nodemgt node rows & detach chains atomically (1:1 nodemgt/store/delete_node.go)
            crate::nodemgt::store::delete_node_conn(&tx, client_uuid).map_err(|e| {
                rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(
                    e.to_string(),
                )))
            })?;

            // Remove client UUID from ping_tasks.clients JSON arrays
            {
                let mut rows_to_update = Vec::new();
                {
                    let mut stmt = tx.prepare("SELECT id, clients FROM ping_tasks")?;
                    let rows = stmt.query_map([], |r| {
                        Ok((r.get::<_, i64>(0)?, r.get::<_, Option<String>>(1)?.unwrap_or_default()))
                    })?;
                    for r in rows {
                        let (id, raw) = r?;
                        if let Ok(arr) = serde_json::from_str::<Vec<String>>(&raw) {
                            let next: Vec<String> = arr.into_iter().filter(|c| c != client_uuid).collect();
                            if next.len() != serde_json::from_str::<Vec<String>>(&raw).unwrap_or_default().len() {
                                rows_to_update.push((id, serde_json::to_string(&next).unwrap_or_else(|_| "[]".into())));
                            }
                        }
                    }
                }
                for (id, encoded) in rows_to_update {
                    tx.execute("UPDATE ping_tasks SET clients = ?1 WHERE id = ?2", params![encoded, id])?;
                    ping_tasks_changed = true;
                }
            }

            // Remove client UUID from load_notifications.clients
            {
                let mut updates = Vec::new();
                let mut deletes = Vec::new();
                {
                    let mut stmt = tx.prepare("SELECT id, clients FROM load_notifications")?;
                    let rows = stmt.query_map([], |r| {
                        Ok((r.get::<_, i64>(0)?, r.get::<_, Option<String>>(1)?.unwrap_or_default()))
                    })?;
                    for r in rows {
                        let (id, raw) = r?;
                        if let Ok(arr) = serde_json::from_str::<Vec<String>>(&raw) {
                            let orig_len = arr.len();
                            let next: Vec<String> = arr.into_iter().filter(|c| c != client_uuid).collect();
                            if next.len() != orig_len {
                                if next.is_empty() {
                                    deletes.push(id);
                                } else {
                                    updates.push((id, serde_json::to_string(&next).unwrap_or_else(|_| "[]".into())));
                                }
                            }
                        }
                    }
                }
                for id in deletes {
                    tx.execute("DELETE FROM load_notifications WHERE id = ?1", params![id])?;
                }
                for (id, encoded) in updates {
                    tx.execute("UPDATE load_notifications SET clients = ?1 WHERE id = ?2", params![encoded, id])?;
                }
            }

            // Remove client UUID from tasks.clients
            {
                let mut updates = Vec::new();
                let mut deletes = Vec::new();
                {
                    let mut stmt = tx.prepare("SELECT task_id, clients FROM tasks")?;
                    let rows = stmt.query_map([], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?.unwrap_or_default()))
                    })?;
                    for r in rows {
                        let (tid, raw) = r?;
                        if let Ok(arr) = serde_json::from_str::<Vec<String>>(&raw) {
                            let orig_len = arr.len();
                            let next: Vec<String> = arr.into_iter().filter(|c| c != client_uuid).collect();
                            if next.len() != orig_len {
                                if next.is_empty() {
                                    deletes.push(tid);
                                } else {
                                    updates.push((tid, serde_json::to_string(&next).unwrap_or_else(|_| "[]".into())));
                                }
                            }
                        }
                    }
                }
                for tid in deletes {
                    tx.execute("DELETE FROM task_results WHERE task_id = ?1", params![tid])?;
                    tx.execute("DELETE FROM tasks WHERE task_id = ?1", params![tid])?;
                }
                for (tid, encoded) in updates {
                    tx.execute("UPDATE tasks SET clients = ?1 WHERE task_id = ?2", params![encoded, tid])?;
                }
            }

            tx.execute("DELETE FROM clients WHERE uuid = ?1", params![client_uuid])?;
            tx.commit()
        });

        match res {
            Ok(()) => {
                self.invalidate_cache();
                Ok(ping_tasks_changed)
            }
            Err(e) => Err(e),
        }
    }

    pub fn save_client_info(&self, mut update: Map<String, Value>) -> Result<(), String> {
        let client_uuid = update
            .get("uuid")
            .and_then(Value::as_str)
            .map(str::to_string)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "invalid client UUID".to_string())?;
        update.remove("remote_control_protected");
        update.remove("uuid");
        if update.is_empty() {
            return Err("no fields to update".to_string());
        }

        // Validate integer fields
        check_optional_nonneg_num(&update, "Cpu.Cores", "cpu_cores", i32::MAX as f64)?;
        check_optional_nonneg_num(&update, "Cpu.PhysicalCores", "cpu_physical_cores", i32::MAX as f64)?;
        check_optional_nonneg_num(&update, "Ram.Total", "mem_total", (i64::MAX - 1) as f64)?;
        check_optional_nonneg_num(&update, "Swap.Total", "swap_total", (i64::MAX - 1) as f64)?;
        check_optional_nonneg_num(&update, "Disk.Total", "disk_total", (i64::MAX - 1) as f64)?;

        let detected_region = update
            .get("region")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let auto_order = self
            .config
            .get_bool_no_write(config::AUTO_ORDER_NEW_CLIENTS_KEY, false);
        let now_str = format_db_time(Utc::now());

        let allowed: &[&str] = &[
            "name",
            "cpu_name",
            "virtualization",
            "arch",
            "cpu_cores",
            "cpu_physical_cores",
            "os",
            "kernel_version",
            "gpu_name",
            "ipv4",
            "ipv6",
            "region",
            "mem_total",
            "swap_total",
            "disk_total",
            "version",
            "remote_protocol",
            "remote_control_enabled",
            "mcp_full",
            "mcp_full_version",
            "firewall",
            "firewall_version",
            "service_protection",
            "service_protection_version",
        ];

        self.db.with_conn_mut(|conn| {
            let tx = conn.transaction()?;
            let current: Option<(String, String)> = tx
                .query_row(
                    "SELECT region, region_override FROM clients WHERE uuid = ?1 LIMIT 1",
                    params![client_uuid],
                    |r| {
                        Ok((
                            r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                            r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                        ))
                    },
                )
                .optional()?;
            let Some((cur_region, cur_override)) = current else {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            };

            apply_map_update_tx(&tx, &client_uuid, &update, allowed, &now_str)?;

            if auto_order && cur_region.is_empty() && !detected_region.is_empty() {
                let effective = if cur_override.is_empty() {
                    detected_region.as_str()
                } else {
                    cur_override.as_str()
                };
                place_client_after_region_peers(&tx, &client_uuid, effective)?;
            }
            tx.commit()
        })?;

        if !auto_order {
            if let Ok(Some(refreshed)) = self.get_client_by_uuid(&client_uuid) {
                self.patch_cached_client(&client_uuid, |dst| {
                    let prev_status = dst.deployment_status.clone();
                    *dst = refreshed;
                    dst.deployment_status = prev_status;
                });
                return Ok(());
            }
        }
        self.invalidate_cache();
        Ok(())
    }

    pub fn save_client_for_dispatch(
        &self,
        updates: Map<String, Value>,
    ) -> Result<(ClientDispatch, bool), String> {
        self.save_client_for_dispatch_at_with_source(
            updates,
            crate::database::billing::PRICE_SOURCE_CLIENT_EDIT,
            Utc::now(),
        )
    }

    pub fn save_client_for_dispatch_with_source(
        &self,
        updates: Map<String, Value>,
        source: &str,
    ) -> Result<(ClientDispatch, bool), String> {
        self.save_client_for_dispatch_at_with_source(updates, source, Utc::now())
    }

    pub fn save_client_for_dispatch_at(
        &self,
        updates: Map<String, Value>,
        now: DateTime<Utc>,
    ) -> Result<(ClientDispatch, bool), String> {
        self.save_client_for_dispatch_at_with_source(
            updates,
            crate::database::billing::PRICE_SOURCE_CLIENT_EDIT,
            now,
        )
    }

    pub fn save_client_for_dispatch_at_with_source(
        &self,
        mut updates: Map<String, Value>,
        source: &str,
        now: DateTime<Utc>,
    ) -> Result<(ClientDispatch, bool), String> {
        let client_uuid = updates
            .get("uuid")
            .and_then(Value::as_str)
            .map(str::to_string)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "invalid client UUID".to_string())?;
        if updates.is_empty() {
            return Err("no fields to update".to_string());
        }

        let mut dispatch_out = ClientDispatch::default();
        let mut schedule_changed_out = false;
        let mut validation_err: Option<String> = None;

        let db_res = self.db.with_conn_mut(|conn| {
            let tx = conn.transaction()?;
            let existing: Option<Client> = tx
                .query_row(
                    &format!("SELECT {CLIENT_COLUMNS} FROM clients WHERE uuid = ?1 LIMIT 1"),
                    params![client_uuid],
                    scan_client_row,
                )
                .optional()?;
            let Some(existing) = existing else {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            };

            let res = prepare_client_update(&existing, &mut updates, now);
            let (match_expired_at, next_reset_day, next_reset_time, next_reset_tz, sched_changed) =
                match res {
                    Ok(v) => v,
                    Err(e) => {
                        validation_err = Some(e);
                        return Ok(());
                    }
                };
            schedule_changed_out = sched_changed;

            let now_str = format_db_time(now);
            if let Err(e) = crate::database::billing::capture_price_version_tx(
                &tx, &existing, &updates, source, now,
            ) {
                validation_err = Some(e);
                return Ok(());
            }
            let allowed: &[&str] = &[
                "name",
                "remark",
                "public_remark",
                "weight",
                "price",
                "billing_cycle",
                "auto_renewal",
                "currency",
                "expired_at",
                "expiry_timezone",
                "group",
                "tags",
                "bandwidth",
                "hidden",
                "region_override",
                "traffic_limit",
                "traffic_limit_type",
                "traffic_reset_day",
                "traffic_reset_time",
                "traffic_reset_timezone",
                "traffic_reset_allowance",
                "traffic_reset_cycle",
            ];

            let affected = apply_map_update_tx_with_match(
                &tx,
                &client_uuid,
                &updates,
                allowed,
                &now_str,
                match_expired_at,
            )?;
            if match_expired_at.is_some() && affected == 0 {
                validation_err = Some(ERR_EXPIRY_ALREADY_CHANGED.to_string());
                return Ok(());
            }

            if sched_changed {
                let mut updated = existing.clone();
                updated.traffic_reset_day = next_reset_day;
                updated.traffic_reset_time = next_reset_time;
                updated.traffic_reset_timezone = next_reset_tz;
                if let Err(e) =
                    crate::database::trafficledger::remap_calibration_on_schedule_change_tx(
                        &tx, &existing, &updated, now,
                    )
                {
                    validation_err = Some(e);
                    return Ok(());
                }
                match sync_deployment_reset_clock_tx(&tx, &client_uuid, &existing, &updated, now) {
                    Ok(d) => dispatch_out = d,
                    Err(e) => {
                        validation_err = Some(e);
                        return Ok(());
                    }
                }
            }
            tx.commit()
        });

        if let Some(err) = validation_err {
            return Err(err);
        }
        db_res?;
        self.invalidate_cache();
        Ok((dispatch_out, schedule_changed_out))
    }

    pub fn adopt_traffic_reset_day(&self, client_uuid: &str, value: &Value) -> Result<(), String> {
        let Some(day) = normalize_traffic_reset_day(value)? else {
            return Ok(());
        };
        self.db.with_conn(|conn| {
            conn.execute(
                "UPDATE clients SET traffic_reset_day = ?1 WHERE uuid = ?2 AND traffic_reset_day IS NULL",
                params![day, client_uuid],
            )?;
            Ok(())
        })?;
        self.invalidate_cache();
        Ok(())
    }

    pub fn set_mcp_capability(&self, uuid: &str, full: bool, mut version: i32) {
        let uuid = uuid.trim();
        if uuid.is_empty() {
            return;
        }
        if !full {
            version = 0;
        }
        {
            let mut g = self.cap_seen.lock().unwrap();
            if g.mcp.get(uuid) == Some(&(full, version)) {
                return;
            }
            g.mcp.insert(uuid.to_string(), (full, version));
        }
        if self
            .db
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE clients SET mcp_full = ?1, mcp_full_version = ?2 WHERE uuid = ?3",
                    params![i32::from(full), version, uuid],
                )?;
                Ok(())
            })
            .is_ok()
        {
            self.patch_cached_client(uuid, |c| {
                c.mcp_full = full;
                c.mcp_full_version = version;
            });
        }
    }

    pub fn set_firewall_capability(&self, uuid: &str, supported: bool, mut version: i32) {
        let uuid = uuid.trim();
        if uuid.is_empty() {
            return;
        }
        if !supported {
            version = 0;
        }
        {
            let mut g = self.cap_seen.lock().unwrap();
            if g.firewall.get(uuid) == Some(&(supported, version)) {
                return;
            }
            g.firewall.insert(uuid.to_string(), (supported, version));
        }
        if self
            .db
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE clients SET firewall = ?1, firewall_version = ?2 WHERE uuid = ?3",
                    params![i32::from(supported), version, uuid],
                )?;
                Ok(())
            })
            .is_ok()
        {
            self.patch_cached_client(uuid, |c| {
                c.firewall = supported;
                c.firewall_version = version;
            });
        }
    }

    pub fn set_protection_capability(&self, uuid: &str, supported: bool, mut version: i32) {
        let uuid = uuid.trim();
        if uuid.is_empty() {
            return;
        }
        if !supported {
            version = 0;
        }
        {
            let mut g = self.cap_seen.lock().unwrap();
            if g.protection.get(uuid) == Some(&(supported, version)) {
                return;
            }
            g.protection.insert(uuid.to_string(), (supported, version));
        }
        if self
            .db
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE clients SET service_protection = ?1, service_protection_version = ?2 WHERE uuid = ?3",
                    params![i32::from(supported), version, uuid],
                )?;
                Ok(())
            })
            .is_ok()
        {
            self.patch_cached_client(uuid, |c| {
                c.service_protection = supported;
                c.service_protection_version = version;
            });
        }
    }

    pub fn get_deployment_profile_with_delivery(
        &self,
        client_uuid: &str,
    ) -> Result<(DeploymentProfile, bool, DeploymentDeliveryState), String> {
        let mut err_out: Option<String> = None;
        let mut result_out: Option<(DeploymentProfile, bool, DeploymentDeliveryState)> = None;
        self.db.with_conn(|conn| {
            match get_deployment_profile_with_delivery_conn(conn, client_uuid) {
                Ok(v) => result_out = Some(v),
                Err(e) => err_out = Some(e),
            }
            Ok(())
        })?;
        if let Some(e) = err_out {
            return Err(e);
        }
        Ok(result_out.unwrap())
    }

    pub fn runtime_config_for_agent(&self, client_uuid: &str) -> Result<Option<ConfigParams>, String> {
        let mut err_out: Option<String> = None;
        let mut cfg_out: Option<ConfigParams> = None;
        self.db.with_conn(|conn| {
            let client = match load_client_reset_fields(conn, client_uuid) {
                Ok(Some(c)) => c,
                Ok(None) => {
                    err_out = Some("record not found".to_string());
                    return Ok(());
                }
                Err(e) => {
                    err_out = Some(e.to_string());
                    return Ok(());
                }
            };
            match get_deployment_profile_with_delivery_conn(conn, client_uuid) {
                Ok((profile, true, delivery)) => {
                    let mut cfg = profile.runtime_config();
                    cfg.revision = delivery.revision;
                    apply_reset_clock(&mut cfg, &client);
                    cfg_out = Some(cfg);
                }
                Ok((_, false, _)) => {
                    if client.traffic_reset_day.is_some() {
                        cfg_out = Some(agent_month_rotate_config(&client));
                    }
                }
                Err(e) => err_out = Some(e),
            }
            Ok(())
        })?;
        if let Some(e) = err_out {
            return Err(e);
        }
        Ok(cfg_out)
    }

    pub fn save_deployment_profile_for_dispatch(
        &self,
        client_uuid: &str,
        mut profile: DeploymentProfile,
    ) -> Result<(DeploymentProfile, DeploymentDeliveryState, bool), String> {
        normalize_deployment_profile(&mut profile)?;
        let encoded = serde_json::to_string(&profile)
            .map_err(|e| format!("encode deployment profile: {e}"))?;
        let now = Utc::now();
        let now_str = format_db_time(now);

        let mut runtime_changed = false;
        let mut state_out = DeploymentDeliveryState::default();
        let mut logic_err: Option<String> = None;

        self.db.with_conn_mut(|conn| {
            let tx = conn.transaction()?;
            let Some(client) = load_client_reset_fields(&tx, client_uuid)? else {
                logic_err = Some("record not found".to_string());
                return Ok(());
            };
            let existing = load_deployment_row(&tx, client_uuid)?;
            runtime_changed = match existing {
                None => true,
                Some(ref ex) => {
                    let mut prev: DeploymentProfile = match serde_json::from_str(&ex.config) {
                        Ok(p) => p,
                        Err(e) => {
                            logic_err = Some(format!("decode existing deployment profile: {e}"));
                            return Ok(());
                        }
                    };
                    if let Err(e) = normalize_deployment_profile(&mut prev) {
                        logic_err = Some(format!("validate existing deployment profile: {e}"));
                        return Ok(());
                    }
                    overlay_traffic_reset_from_client(&mut prev, &client);
                    prev.runtime_config() != profile.runtime_config()
                        || ex.delivery_status == DEPLOYMENT_DELIVERY_FAILED
                }
            };

            let mut row = match existing {
                Some(ex) => ex,
                None => ClientDeploymentProfileRow {
                    client: client_uuid.to_string(),
                    config: String::new(),
                    revision: 0,
                    delivery_status: DEPLOYMENT_DELIVERY_SAVED.to_string(),
                    delivery_error: String::new(),
                    saved_at: Some(now),
                    delivery_updated_at: Some(now),
                    sent_at: None,
                    finished_at: None,
                    created_at: now,
                    updated_at: now,
                },
            };
            row.config = encoded.clone();
            row.saved_at = Some(now);
            row.updated_at = now;
            if runtime_changed {
                row.revision = row.revision.wrapping_add(1).max(1);
                row.delivery_status = DEPLOYMENT_DELIVERY_SAVED.to_string();
                row.delivery_error.clear();
                row.delivery_updated_at = Some(now);
                row.sent_at = None;
                row.finished_at = None;
            }

            let reset_day = if profile.enable_month_rotate {
                profile.month_rotate
            } else {
                0
            };
            let clock = if profile.month_rotate_time.is_empty() {
                trafficreset::DEFAULT_TIME
            } else {
                &profile.month_rotate_time
            };
            let tz = if profile.month_rotate_timezone.is_empty() {
                trafficreset::DEFAULT_TIMEZONE
            } else {
                &profile.month_rotate_timezone
            };
            tx.execute(
                "UPDATE clients SET traffic_reset_day = ?1, traffic_reset_time = ?2, traffic_reset_timezone = ?3 WHERE uuid = ?4",
                params![reset_day, clock, tz, client_uuid],
            )?;

            upsert_deployment_row(&tx, &row, &now_str)?;
            state_out = deployment_delivery_state(&row);
            tx.commit()
        })?;

        if let Some(e) = logic_err {
            return Err(e);
        }
        self.invalidate_cache();
        Ok((profile, state_out, runtime_changed))
    }

    pub fn mark_deployment_config_sent(&self, client_uuid: &str, revision: u64) -> Result<bool, String> {
        if revision == 0 {
            return Ok(false);
        }
        let now_str = format_db_time(Utc::now());
        let affected = self.db.with_conn(|conn| {
            conn.execute(
                "UPDATE client_deployment_profiles
                 SET delivery_status = ?1, delivery_error = '', delivery_updated_at = ?2, sent_at = ?2
                 WHERE client = ?3 AND revision = ?4 AND delivery_status IN (?5, ?1)",
                params![
                    DEPLOYMENT_DELIVERY_SENT,
                    now_str,
                    client_uuid,
                    revision as i64,
                    DEPLOYMENT_DELIVERY_SAVED
                ],
            )
        })?;
        if affected > 0 {
            self.patch_cached_client(client_uuid, |c| {
                c.deployment_status = DEPLOYMENT_DELIVERY_SENT.to_string();
            });
        }
        Ok(affected > 0)
    }

    pub fn complete_deployment_config(
        &self,
        client_uuid: &str,
        result: &ConfigResultParams,
    ) -> Result<bool, String> {
        if result.revision == 0
            || (result.status != DEPLOYMENT_DELIVERY_APPLIED
                && result.status != DEPLOYMENT_DELIVERY_FAILED)
        {
            return Err("invalid deployment config result".to_string());
        }
        let mut err_msg: String = result
            .error
            .trim()
            .chars()
            .filter(|&c| (c as u32) >= 0x20 && (c as u32) != 0x7f)
            .collect();
        while err_msg.len() > DEPLOYMENT_DELIVERY_ERROR_LIMIT {
            err_msg.pop();
        }
        if result.status == DEPLOYMENT_DELIVERY_APPLIED {
            err_msg.clear();
        }
        let now_str = format_db_time(Utc::now());
        let affected = self.db.with_conn(|conn| {
            conn.execute(
                "UPDATE client_deployment_profiles
                 SET delivery_status = ?1, delivery_error = ?2, delivery_updated_at = ?3, finished_at = ?3
                 WHERE client = ?4 AND revision = ?5",
                params![result.status, err_msg, now_str, client_uuid, result.revision as i64],
            )
        })?;
        if affected > 0 {
            let status = result.status.clone();
            self.patch_cached_client(client_uuid, move |c| {
                c.deployment_status = status;
            });
        }
        Ok(affected > 0)
    }

    pub fn adopt_deployment_runtime_config(
        &self,
        client_uuid: &str,
        platform: &str,
        config: &ConfigParams,
    ) -> Result<bool, String> {
        let mut reported = deployment_profile_from_runtime(platform, config)?;
        let now = Utc::now();
        let now_str = format_db_time(now);
        let mut adopted = false;
        let mut changed = false;
        let mut logic_err: Option<String> = None;

        self.db.with_conn_mut(|conn| {
            let tx = conn.transaction()?;
            let Some(client) = load_client_reset_fields(&tx, client_uuid)? else {
                logic_err = Some("record not found".to_string());
                return Ok(());
            };
            if client.traffic_reset_day.is_some() {
                overlay_traffic_reset_from_client(&mut reported, &client);
            }
            if let Err(e) = normalize_deployment_profile(&mut reported) {
                logic_err = Some(e);
                return Ok(());
            }
            let encoded = match serde_json::to_string(&reported) {
                Ok(s) => s,
                Err(e) => {
                    logic_err = Some(format!("encode reported deployment profile: {e}"));
                    return Ok(());
                }
            };
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO client_deployment_profiles (
                    client, config, revision, delivery_status, delivery_error,
                    saved_at, delivery_updated_at, sent_at, finished_at, created_at, updated_at
                 ) VALUES (?1, ?2, 1, ?3, '', ?4, ?4, NULL, ?4, ?4, ?4)",
                params![client_uuid, encoded, DEPLOYMENT_DELIVERY_APPLIED, now_str],
            )?;
            if inserted == 0 {
                if let Some(existing) = load_deployment_row(&tx, client_uuid)? {
                    let mut managed: DeploymentProfile = match serde_json::from_str(&existing.config) {
                        Ok(p) => p,
                        Err(e) => {
                            logic_err = Some(format!("decode managed deployment profile: {e}"));
                            return Ok(());
                        }
                    };
                    if client.traffic_reset_day.is_some() {
                        overlay_traffic_reset_from_client(&mut managed, &client);
                    }
                    if let Err(e) = normalize_deployment_profile(&mut managed) {
                        logic_err = Some(format!("validate managed deployment profile: {e}"));
                        return Ok(());
                    }
                    let saved_at_str = format_db_time(existing.saved_at.unwrap_or(now));
                    if managed.runtime_config() == reported.runtime_config() {
                        let rev = existing.revision.max(1);
                        if existing.revision != rev
                            || existing.delivery_status != DEPLOYMENT_DELIVERY_APPLIED
                            || !existing.delivery_error.is_empty()
                        {
                            changed = true;
                            tx.execute(
                                "UPDATE client_deployment_profiles
                                 SET revision = ?1, delivery_status = ?2, delivery_error = '',
                                     delivery_updated_at = ?3, finished_at = ?3, saved_at = ?4
                                 WHERE client = ?5 AND revision = ?6 AND config = ?7",
                                params![
                                    rev as i64,
                                    DEPLOYMENT_DELIVERY_APPLIED,
                                    now_str,
                                    saved_at_str,
                                    client_uuid,
                                    existing.revision as i64,
                                    existing.config
                                ],
                            )?;
                        }
                    } else if existing.revision == 0 {
                        changed = true;
                        tx.execute(
                            "UPDATE client_deployment_profiles
                             SET revision = 1, delivery_status = ?1, delivery_error = '',
                                 delivery_updated_at = ?2, sent_at = NULL, finished_at = NULL, saved_at = ?3
                             WHERE client = ?4 AND revision = 0 AND config = ?5",
                            params![
                                DEPLOYMENT_DELIVERY_SAVED,
                                now_str,
                                saved_at_str,
                                client_uuid,
                                existing.config
                            ],
                        )?;
                    }
                }
            } else {
                adopted = true;
                changed = true;
                if client.traffic_reset_day.is_none() {
                    let reset_day = if reported.enable_month_rotate {
                        reported.month_rotate
                    } else {
                        0
                    };
                    let clock = if reported.month_rotate_time.is_empty() {
                        trafficreset::DEFAULT_TIME
                    } else {
                        &reported.month_rotate_time
                    };
                    let tz = if reported.month_rotate_timezone.is_empty() {
                        trafficreset::DEFAULT_TIMEZONE
                    } else {
                        &reported.month_rotate_timezone
                    };
                    tx.execute(
                        "UPDATE clients SET traffic_reset_day = ?1, traffic_reset_time = ?2, traffic_reset_timezone = ?3 WHERE uuid = ?4",
                        params![reset_day, clock, tz, client_uuid],
                    )?;
                }
            }
            tx.commit()
        })?;

        if let Some(e) = logic_err {
            return Err(e);
        }
        if changed {
            self.invalidate_cache();
        }
        Ok(adopted)
    }

    pub fn persist_traffic_display_fields(&self) -> Result<(), String> {
        let mut clients = self.load_all_clients_from_db()?;
        let now = Utc::now();
        let mut updated = false;
        self.db.with_conn_mut(|conn| {
            let tx = conn.transaction()?;
            for c in &mut clients {
                if apply_client_display_fields(c, now) {
                    tx.execute(
                        "UPDATE clients SET traffic_reset_allowance = ?1, traffic_reset_cycle = ?2 WHERE uuid = ?3",
                        params![c.traffic_reset_allowance, c.traffic_reset_cycle, c.uuid],
                    )?;
                    updated = true;
                }
            }
            tx.commit()
        })?;
        if updated {
            self.invalidate_cache();
        }
        Ok(())
    }
}

pub fn report_verify(report: &Report) -> Result<(), String> {
    if report.cpu.usage.is_nan()
        || !report.cpu.usage.is_finite()
        || report.cpu.usage < 0.0
        || report.cpu.usage > 100.0
    {
        return Err("CPU.Usage must be between 0 and 100".to_string());
    }
    if report.load.load1.is_nan()
        || !report.load.load1.is_finite()
        || report.load.load1 < 0.0
        || report.load.load1 > 1000.0
    {
        return Err(format!(
            "Load.Load1 must be non-negative, got {:.2}",
            report.load.load1
        ));
    }
    for (name, val) in [
        ("Ram.Used", report.ram.used),
        ("Ram.Total", report.ram.total),
        ("Swap.Used", report.swap.used),
        ("Swap.Total", report.swap.total),
        ("Disk.Used", report.disk.used),
        ("Disk.Total", report.disk.total),
        ("Network.Up", report.network.up),
        ("Network.Down", report.network.down),
        ("Network.TotalUp", report.network.total_up),
        ("Network.TotalDown", report.network.total_down),
    ] {
        if val < 0 {
            return Err(format!("{name} must be non-negative, got {val}"));
        }
        if val > i64::MAX - 1 {
            return Err(format!("{name} exceeds int64 max limit: {val}"));
        }
    }
    if report.process < 0 {
        return Err(format!("Process must be non-negative: {}", report.process));
    }
    if report.connections.tcp < 0 {
        return Err(format!(
            "Connections.TCP must be non-negative: {}",
            report.connections.tcp
        ));
    }
    if report.connections.udp < 0 {
        return Err(format!(
            "Connections.UDP must be non-negative: {}",
            report.connections.udp
        ));
    }
    Ok(())
}

pub fn apply_client_display_fields(client: &mut Client, now: DateTime<Utc>) -> bool {
    let mut changed = false;
    let (next_cycle, remapped) = trafficreset::remap_legacy_custom_cycle_key(
        &client.traffic_reset_cycle,
        client.traffic_reset_day,
        &client.traffic_reset_time,
        &client.traffic_reset_timezone,
        now,
    );
    if remapped {
        client.traffic_reset_cycle = next_cycle;
        changed = true;
    }
    let cycle = trafficreset::Schedule::from_fields(
        client.traffic_reset_day,
        &client.traffic_reset_time,
        &client.traffic_reset_timezone,
    )
    .cycle_key(now);
    if client.traffic_reset_allowance < 0 || cycle.is_empty() || client.traffic_reset_cycle != cycle {
        if client.traffic_reset_allowance != 0 || !client.traffic_reset_cycle.is_empty() {
            client.traffic_reset_allowance = 0;
            client.traffic_reset_cycle.clear();
            changed = true;
        }
    }
    let mut type_name = client.traffic_limit_type.trim().to_ascii_lowercase();
    if normalize_traffic_type(&type_name).is_err() {
        type_name = "sum".to_string();
    }
    client.effective_traffic_limit = client.traffic_limit;
    client.effective_traffic_type = type_name;
    if client.traffic_reset_allowance > 0 {
        client.effective_traffic_limit = client
            .traffic_limit
            .saturating_add(client.traffic_reset_allowance);
    }
    if !client.region_override.is_empty() {
        client.region = client.region_override.clone();
    }
    changed
}

pub fn effective_traffic_limit(mut client: Client, now: DateTime<Utc>) -> (i64, String) {
    apply_client_display_fields(&mut client, now);
    (client.effective_traffic_limit, client.effective_traffic_type)
}

pub fn normalize_traffic_type(value: &str) -> Result<String, String> {
    let v = value.trim().to_ascii_lowercase();
    match v.as_str() {
        "sum" | "max" | "min" | "up" | "down" => Ok(v),
        _ => Err("traffic type must be one of sum, max, min, up, or down".to_string()),
    }
}

pub fn normalize_region_override(value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() == 2 && trimmed.is_ascii() {
        let bytes = trimmed.as_bytes();
        let a = bytes[0].to_ascii_uppercase();
        let b = bytes[1].to_ascii_uppercase();
        if a.is_ascii_uppercase() && b.is_ascii_uppercase() {
            let r0 = char::from_u32(0x1F1E6 + (a - b'A') as u32).unwrap();
            let r1 = char::from_u32(0x1F1E6 + (b - b'A') as u32).unwrap();
            return Ok(format!("{r0}{r1}"));
        }
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() == 2
        && (0x1F1E6..=0x1F1FF).contains(&(chars[0] as u32))
        && (0x1F1E6..=0x1F1FF).contains(&(chars[1] as u32))
    {
        return Ok(trimmed.to_string());
    }
    Err("region_override must be a two-letter country code or country flag".to_string())
}

pub fn normalize_bandwidth(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let mut fields: Vec<String> = trimmed.split_whitespace().map(str::to_string).collect();
    if let Some((num, unit)) = split_glued_bandwidth(&fields[0]) {
        let mut out = vec![num, unit];
        out.extend(fields.drain(1..));
        return out.join(" ");
    }
    fields.join(" ")
}

fn split_glued_bandwidth(s: &str) -> Option<(String, String)> {
    let bytes = s.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() && bytes[idx].is_ascii_digit() {
        idx += 1;
    }
    if idx > 0 && idx < bytes.len() && bytes[idx] == b'.' {
        let mut frac = idx + 1;
        while frac < bytes.len() && bytes[frac].is_ascii_digit() {
            frac += 1;
        }
        if frac > idx + 1 {
            idx = frac;
        }
    }
    if idx == 0 || idx == bytes.len() {
        return None;
    }
    Some((s[..idx].to_string(), s[idx..].to_string()))
}

pub fn normalize_traffic_reset_day(value: &Value) -> Result<Option<i32>, String> {
    if value.is_null() {
        return Ok(None);
    }
    let f = value
        .as_f64()
        .ok_or_else(|| "traffic_reset_day must be an integer from 0 to 31".to_string())?;
    if !f.is_finite() || f.fract() != 0.0 || !(0.0..=31.0).contains(&f) {
        return Err("traffic_reset_day must be an integer from 0 to 31".to_string());
    }
    Ok(Some(f as i32))
}

pub fn agent_month_rotate_config(client: &Client) -> ConfigParams {
    let day = client.traffic_reset_day.unwrap_or(0);
    let clock = trafficreset::normalize_clock(&client.traffic_reset_time)
        .unwrap_or_else(|_| trafficreset::DEFAULT_TIME.to_string());
    let timezone = trafficreset::normalize_timezone(&client.traffic_reset_timezone)
        .unwrap_or_else(|_| trafficreset::DEFAULT_TIMEZONE.to_string());
    ConfigParams {
        month_rotate: Some(day),
        month_rotate_time: Some(clock),
        month_rotate_timezone: Some(timezone),
        ..Default::default()
    }
}

pub fn apply_reset_clock(config: &mut ConfigParams, client: &Client) {
    let reset = agent_month_rotate_config(client);
    config.month_rotate = reset.month_rotate;
    config.month_rotate_time = reset.month_rotate_time;
    config.month_rotate_timezone = reset.month_rotate_timezone;
}

pub fn normalize_deployment_profile(profile: &mut DeploymentProfile) -> Result<(), String> {
    profile.platform = profile.platform.trim().to_ascii_lowercase();
    match profile.platform.as_str() {
        "linux" | "windows" | "macos" | "docker" => {}
        _ => return Err("platform must be linux, windows, macos, or docker".to_string()),
    }
    profile.ghproxy = normalize_profile_text("ghproxy", &profile.ghproxy, 2048)?;
    profile.dir = normalize_profile_text("dir", &profile.dir, 1024)?;
    profile.service_name = normalize_profile_text("service_name", &profile.service_name, 128)?;
    profile.include_nics = normalize_profile_text("include_nics", &profile.include_nics, 1024)?;
    profile.exclude_nics = normalize_profile_text("exclude_nics", &profile.exclude_nics, 1024)?;
    profile.include_mountpoints =
        normalize_profile_text("include_mountpoints", &profile.include_mountpoints, 2048)?;

    if profile.enable_ghproxy && !profile.ghproxy.is_empty() {
        let parsed = url::Url::parse(&profile.ghproxy)
            .map_err(|_| "ghproxy must be an http or https URL".to_string())?;
        if (parsed.scheme() != "http" && parsed.scheme() != "https") || parsed.host_str().is_none()
        {
            return Err("ghproxy must be an http or https URL".to_string());
        }
    }
    if profile.enable_custom_service_name && !profile.service_name.is_empty() {
        for ch in profile.service_name.chars() {
            if !(ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '@' | '-')) {
                return Err("service_name contains an unsupported character".to_string());
            }
        }
    }
    if !profile.enable_include_nics {
        profile.include_nics.clear();
    }
    if !profile.enable_exclude_nics {
        profile.exclude_nics.clear();
    }
    if !profile.enable_include_mountpoints {
        profile.include_mountpoints.clear();
    }
    if profile.enable_interval {
        if !(1.0..=3600.0).contains(&profile.interval) {
            return Err("interval must be between 1 and 3600 seconds".to_string());
        }
    } else {
        profile.interval = 0.0;
    }
    if profile.enable_month_rotate {
        if !(1..=31).contains(&profile.month_rotate) {
            return Err("month_rotate must be a day from 1 to 31".to_string());
        }
    } else {
        profile.month_rotate = 0;
    }
    profile.month_rotate_time = trafficreset::normalize_clock(&profile.month_rotate_time)?;
    profile.month_rotate_timezone =
        trafficreset::normalize_timezone(&profile.month_rotate_timezone)?;
    Ok(())
}

fn normalize_profile_text(field: &str, value: &str, max_len: usize) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.len() > max_len {
        return Err(format!("{field} is too long"));
    }
    if trimmed.contains(['\0', '\r', '\n']) {
        return Err(format!("{field} must not contain control characters"));
    }
    Ok(trimmed.to_string())
}

fn deployment_platform_from_agent(platform: &str) -> String {
    match platform.trim().to_ascii_lowercase().as_str() {
        "windows" => "windows".to_string(),
        "darwin" | "macos" => "macos".to_string(),
        "docker" => "docker".to_string(),
        _ => "linux".to_string(),
    }
}

fn deployment_profile_from_runtime(
    platform: &str,
    config: &ConfigParams,
) -> Result<DeploymentProfile, String> {
    let mut profile = DeploymentProfile {
        platform: deployment_platform_from_agent(platform),
        ..Default::default()
    };
    if let Some(mr) = config.month_rotate {
        if !(0..=31).contains(&mr) {
            return Err("month_rotate must be 0 or a day from 1 to 31".to_string());
        }
        profile.enable_month_rotate = mr > 0;
        profile.month_rotate = mr;
    }
    if let Some(ref t) = config.month_rotate_time {
        profile.month_rotate_time = t.clone();
    }
    if let Some(ref tz) = config.month_rotate_timezone {
        profile.month_rotate_timezone = tz.clone();
    }
    if let Some(iv) = config.interval {
        if !(1.0..=3600.0).contains(&iv) {
            return Err("interval must be between 1 and 3600 seconds".to_string());
        }
        profile.enable_interval = iv != DEFAULT_REPORT_INTERVAL;
        profile.interval = iv;
    }
    if let Some(ref v) = config.include_nics {
        profile.include_nics = v.clone();
        profile.enable_include_nics = !v.trim().is_empty();
    }
    if let Some(ref v) = config.exclude_nics {
        profile.exclude_nics = v.clone();
        profile.enable_exclude_nics = !v.trim().is_empty();
    }
    if let Some(ref v) = config.include_mountpoints {
        profile.include_mountpoints = v.clone();
        profile.enable_include_mountpoints = !v.trim().is_empty();
    }
    if let Some(v) = config.memory_include_cache {
        profile.memory_include_cache = v;
    }
    if let Some(v) = config.enable_gpu {
        profile.enable_gpu = v;
    }
    normalize_deployment_profile(&mut profile)?;
    Ok(profile)
}

fn overlay_traffic_reset_from_client(profile: &mut DeploymentProfile, client: &Client) {
    profile.enable_month_rotate = matches!(client.traffic_reset_day, Some(d) if d > 0);
    profile.month_rotate = if profile.enable_month_rotate {
        client.traffic_reset_day.unwrap_or(0)
    } else {
        0
    };
    profile.month_rotate_time = trafficreset::normalize_clock(&client.traffic_reset_time)
        .unwrap_or_else(|_| trafficreset::DEFAULT_TIME.to_string());
    profile.month_rotate_timezone = trafficreset::normalize_timezone(&client.traffic_reset_timezone)
        .unwrap_or_else(|_| trafficreset::DEFAULT_TIMEZONE.to_string());
}

fn default_deployment_profile(client: &Client) -> DeploymentProfile {
    let mut p = DeploymentProfile {
        platform: "linux".to_string(),
        ..Default::default()
    };
    overlay_traffic_reset_from_client(&mut p, client);
    p
}

fn deployment_delivery_state(stored: &ClientDeploymentProfileRow) -> DeploymentDeliveryState {
    let status = if stored.delivery_status.is_empty() {
        DEPLOYMENT_DELIVERY_SAVED.to_string()
    } else {
        stored.delivery_status.clone()
    };
    DeploymentDeliveryState {
        revision: stored.revision,
        status,
        error: stored.delivery_error.clone(),
        saved_at: stored.saved_at.unwrap_or(stored.updated_at),
        updated_at: stored.delivery_updated_at,
        sent_at: stored.sent_at,
        finished_at: stored.finished_at,
    }
}

fn load_client_reset_fields(conn: &Connection, uuid: &str) -> Result<Option<Client>, rusqlite::Error> {
    conn.query_row(
        &format!("SELECT {CLIENT_COLUMNS} FROM clients WHERE uuid = ?1 LIMIT 1"),
        params![uuid],
        scan_client_row,
    )
    .optional()
}

fn load_deployment_row(
    conn: &Connection,
    client_uuid: &str,
) -> Result<Option<ClientDeploymentProfileRow>, rusqlite::Error> {
    conn.query_row(
        "SELECT client, config, revision, delivery_status, delivery_error,
                saved_at, delivery_updated_at, sent_at, finished_at, created_at, updated_at
         FROM client_deployment_profiles WHERE client = ?1 LIMIT 1",
        params![client_uuid],
        |r| {
            Ok(ClientDeploymentProfileRow {
                client: r.get(0)?,
                config: r.get(1)?,
                revision: r.get::<_, i64>(2)?.max(0) as u64,
                delivery_status: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                delivery_error: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                saved_at: parse_db_time_opt(r.get(5)?),
                delivery_updated_at: parse_db_time_opt(r.get(6)?),
                sent_at: parse_db_time_opt(r.get(7)?),
                finished_at: parse_db_time_opt(r.get(8)?),
                created_at: parse_db_time(r.get(9)?),
                updated_at: parse_db_time(r.get(10)?),
            })
        },
    )
    .optional()
}

fn upsert_deployment_row(
    tx: &Transaction<'_>,
    row: &ClientDeploymentProfileRow,
    now_str: &str,
) -> Result<(), rusqlite::Error> {
    let saved_at = row.saved_at.map(format_db_time);
    let del_upd = row.delivery_updated_at.map(format_db_time);
    let sent_at = row.sent_at.map(format_db_time);
    let fin_at = row.finished_at.map(format_db_time);
    let created = format_db_time(row.created_at);
    tx.execute(
        "INSERT INTO client_deployment_profiles (
            client, config, revision, delivery_status, delivery_error,
            saved_at, delivery_updated_at, sent_at, finished_at, created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT(client) DO UPDATE SET
            config = excluded.config,
            revision = excluded.revision,
            delivery_status = excluded.delivery_status,
            delivery_error = excluded.delivery_error,
            saved_at = excluded.saved_at,
            delivery_updated_at = excluded.delivery_updated_at,
            sent_at = excluded.sent_at,
            finished_at = excluded.finished_at,
            updated_at = excluded.updated_at",
        params![
            row.client,
            row.config,
            row.revision as i64,
            row.delivery_status,
            row.delivery_error,
            saved_at,
            del_upd,
            sent_at,
            fin_at,
            created,
            now_str,
        ],
    )?;
    Ok(())
}

fn get_deployment_profile_with_delivery_conn(
    conn: &Connection,
    client_uuid: &str,
) -> Result<(DeploymentProfile, bool, DeploymentDeliveryState), String> {
    let client = load_client_reset_fields(conn, client_uuid)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "record not found".to_string())?;
    let stored = load_deployment_row(conn, client_uuid).map_err(|e| e.to_string())?;
    let Some(stored) = stored else {
        return Ok((default_deployment_profile(&client), false, DeploymentDeliveryState::default()));
    };
    let mut profile: DeploymentProfile = serde_json::from_str(&stored.config)
        .map_err(|e| format!("decode deployment profile: {e}"))?;
    normalize_deployment_profile(&mut profile)
        .map_err(|e| format!("validate stored deployment profile: {e}"))?;
    overlay_traffic_reset_from_client(&mut profile, &client);
    Ok((profile, true, deployment_delivery_state(&stored)))
}

fn sync_deployment_reset_clock_tx(
    tx: &Transaction<'_>,
    client_uuid: &str,
    previous: &Client,
    next: &Client,
    now: DateTime<Utc>,
) -> Result<ClientDispatch, String> {
    let stored = load_deployment_row(tx, client_uuid).map_err(|e| e.to_string())?;
    let Some(mut stored) = stored else {
        return Ok(ClientDispatch {
            config: agent_month_rotate_config(next),
            ..Default::default()
        });
    };
    let mut profile: DeploymentProfile = serde_json::from_str(&stored.config)
        .map_err(|e| format!("decode existing deployment profile: {e}"))?;
    normalize_deployment_profile(&mut profile)
        .map_err(|e| format!("validate existing deployment profile: {e}"))?;

    let mut before = profile.clone();
    overlay_traffic_reset_from_client(&mut before, previous);
    let mut after = profile;
    overlay_traffic_reset_from_client(&mut after, next);

    if before.runtime_config() == after.runtime_config() {
        let mut cfg = after.runtime_config();
        cfg.revision = stored.revision;
        apply_reset_clock(&mut cfg, next);
        return Ok(ClientDispatch {
            runtime_changed: false,
            has_profile: true,
            config: cfg,
            delivery: deployment_delivery_state(&stored),
        });
    }

    let encoded = serde_json::to_string(&after)
        .map_err(|e| format!("encode deployment profile: {e}"))?;
    let rev = stored.revision.wrapping_add(1).max(1);
    let now_str = format_db_time(now);
    stored.config = encoded;
    stored.revision = rev;
    stored.delivery_status = DEPLOYMENT_DELIVERY_SAVED.to_string();
    stored.delivery_error.clear();
    stored.saved_at = Some(now);
    stored.delivery_updated_at = Some(now);
    stored.sent_at = None;
    stored.finished_at = None;
    stored.updated_at = now;
    upsert_deployment_row(tx, &stored, &now_str).map_err(|e| e.to_string())?;

    let mut cfg = after.runtime_config();
    cfg.revision = stored.revision;
    apply_reset_clock(&mut cfg, next);
    Ok(ClientDispatch {
        runtime_changed: true,
        has_profile: true,
        config: cfg,
        delivery: deployment_delivery_state(&stored),
    })
}

fn prepare_client_update(
    existing: &Client,
    updates: &mut Map<String, Value>,
    now: DateTime<Utc>,
) -> Result<(Option<DateTime<Utc>>, Option<i32>, String, String, bool), String> {
    if let Some(v) = updates.get("traffic_limit").cloned() {
        let num = value_to_i64(&v)
            .filter(|&n| n >= 0)
            .ok_or_else(|| format!("traffic_limit must be a valid non-negative int64 value, got {v}"))?;
        updates.insert("traffic_limit".into(), Value::from(num));
    }
    if let Some(v) = updates.get("traffic_limit_type").cloned() {
        let s = v
            .as_str()
            .ok_or_else(|| "traffic_limit_type must be a string".to_string())?;
        let norm = normalize_traffic_type(s)?;
        updates.insert("traffic_limit_type".into(), Value::String(norm));
    }
    if let Some(v) = updates.get("region_override").cloned() {
        let s = v
            .as_str()
            .ok_or_else(|| "region_override must be a string".to_string())?;
        let norm = normalize_region_override(s)?;
        updates.insert("region_override".into(), Value::String(norm));
    }
    if let Some(v) = updates.get("bandwidth").cloned() {
        let s = v
            .as_str()
            .ok_or_else(|| "bandwidth must be a string".to_string())?;
        updates.insert("bandwidth".into(), Value::String(normalize_bandwidth(s)));
    }

    let mut reset_day = existing.traffic_reset_day;
    let day_changed = updates.contains_key("traffic_reset_day");
    if let Some(v) = updates.get("traffic_reset_day").cloned() {
        let norm = normalize_traffic_reset_day(&v)?;
        reset_day = norm;
        match norm {
            None => updates.insert("traffic_reset_day".into(), Value::Null),
            Some(d) => updates.insert("traffic_reset_day".into(), Value::from(d)),
        };
    }

    let mut reset_time = existing.traffic_reset_time.clone();
    let time_changed = updates.contains_key("traffic_reset_time");
    if let Some(v) = updates.get("traffic_reset_time").cloned() {
        let s = v
            .as_str()
            .ok_or_else(|| "traffic_reset_time must be a string".to_string())?;
        let norm = trafficreset::normalize_clock(s)?;
        reset_time = norm.clone();
        updates.insert("traffic_reset_time".into(), Value::String(norm));
    }

    let mut reset_tz = existing.traffic_reset_timezone.clone();
    let tz_changed = updates.contains_key("traffic_reset_timezone");
    if let Some(v) = updates.get("traffic_reset_timezone").cloned() {
        let s = v
            .as_str()
            .ok_or_else(|| "traffic_reset_timezone must be a string".to_string())?;
        let norm = trafficreset::normalize_timezone(s)?;
        reset_tz = norm.clone();
        updates.insert("traffic_reset_timezone".into(), Value::String(norm));
    }

    let mut reset_allowance = existing.traffic_reset_allowance;
    let allowance_changed = updates.contains_key("traffic_reset_allowance");
    if let Some(v) = updates.get("traffic_reset_allowance").cloned() {
        let num = value_to_i64(&v)
            .filter(|&n| n >= 0)
            .ok_or_else(|| "traffic_reset_allowance must be a valid non-negative integer".to_string())?;
        reset_allowance = num;
        updates.insert("traffic_reset_allowance".into(), Value::from(num));
    }

    let cur_cycle = trafficreset::Schedule::from_fields(reset_day, &reset_time, &reset_tz).cycle_key(now);
    if allowance_changed {
        if reset_allowance > 0 {
            if cur_cycle.is_empty() {
                return Err("set a traffic reset day from 1 to 31 before adding reset traffic".to_string());
            }
            let limit = updates
                .get("traffic_limit")
                .and_then(value_to_i64)
                .unwrap_or(existing.traffic_limit);
            if limit > i64::MAX - reset_allowance {
                return Err("traffic limit plus reset traffic is too large".to_string());
            }
            updates.insert("traffic_reset_cycle".into(), Value::String(cur_cycle));
        } else {
            updates.insert("traffic_reset_cycle".into(), Value::String(String::new()));
        }
    } else if day_changed || time_changed || tz_changed {
        if reset_allowance <= 0 || cur_cycle.is_empty() {
            updates.insert("traffic_reset_allowance".into(), Value::from(0));
            updates.insert("traffic_reset_cycle".into(), Value::String(String::new()));
        } else {
            updates.insert("traffic_reset_cycle".into(), Value::String(cur_cycle));
        }
    }

    if let Some(v) = updates.get("currency").cloned() {
        let s = v.as_str().ok_or_else(|| "currency must be a string".to_string())?.trim();
        let norm = if s.eq_ignore_ascii_case("CAD")
            || s.eq_ignore_ascii_case("CA$")
            || s.eq_ignore_ascii_case("C$")
        {
            "CAD".to_string()
        } else if s.eq_ignore_ascii_case("HKD") || s.eq_ignore_ascii_case("HK$") {
            "HKD".to_string()
        } else {
            s.to_string()
        };
        updates.insert("currency".into(), Value::String(norm));
    }

    let has_expired_at = updates.contains_key("expired_at");
    let local_raw = updates.remove("expiry_local_datetime");
    let has_local = local_raw.is_some();
    let renew_expiry = updates
        .remove("renew_expiry")
        .map(|v| value_to_bool(&v))
        .unwrap_or(false);

    if has_expired_at && has_local {
        return Err("expired_at and expiry_local_datetime cannot be set together".to_string());
    }
    if renew_expiry && (has_expired_at || has_local) {
        return Err("renew_expiry cannot be combined with expired_at or expiry_local_datetime".to_string());
    }
    if renew_expiry && updates.contains_key("billing_cycle") {
        return Err("renew_expiry cannot be combined with billing_cycle".to_string());
    }
    if renew_expiry && updates.contains_key("expiry_timezone") {
        return Err("renew_expiry cannot be combined with expiry_timezone".to_string());
    }

    let mut timezone = existing.expiry_timezone.clone();
    if let Some(v) = updates.get("expiry_timezone").cloned() {
        let s = v
            .as_str()
            .ok_or_else(|| "expiry_timezone must be a string".to_string())?;
        let norm = expiry::normalize_timezone(s)?;
        timezone = norm.clone();
        updates.insert("expiry_timezone".into(), Value::String(norm));
    } else if timezone.trim().is_empty() {
        timezone = expiry::DEFAULT_TIMEZONE.to_string();
        if has_local {
            updates.insert("expiry_timezone".into(), Value::String(timezone.clone()));
        }
    }

    let mut match_expired_at: Option<DateTime<Utc>> = None;
    if let Some(local_val) = local_raw {
        let s = local_val
            .as_str()
            .ok_or_else(|| "expiry local datetime must be YYYY-MM-DDTHH:mm:ss".to_string())?;
        let dt = expiry::parse_local_datetime(s, &timezone)?;
        updates.insert("expired_at".into(), Value::String(format_db_time(dt)));
    } else if renew_expiry {
        if expiry::is_long_term(existing.expired_at) {
            return Err("long-term expiry cannot be renewed early".to_string());
        }
        if existing.billing_cycle <= 0 {
            return Err("billing cycle must be positive".to_string());
        }
        let exp = existing.expired_at.unwrap();
        let next = expiry::next_due(exp, &timezone, existing.billing_cycle, now)?;
        updates.insert("expired_at".into(), Value::String(format_db_time(next)));
        if !updates.contains_key("_match_expired_at") {
            match_expired_at = Some(exp);
        }
    } else if let Some(v) = updates.get("expired_at").cloned() {
        if v.is_null() {
            updates.insert("expired_at".into(), Value::Null);
        } else {
            let dt = parse_rfc3339_value(&v, "expired_at")?;
            updates.insert("expired_at".into(), Value::String(format_db_time(dt)));
        }
    }

    if let Some(mval) = updates.remove("_match_expired_at") {
        match_expired_at = Some(parse_rfc3339_value(&mval, "_match_expired_at")?);
    }

    Ok((
        match_expired_at,
        reset_day,
        reset_time,
        reset_tz,
        day_changed || time_changed || tz_changed,
    ))
}

fn parse_rfc3339_value(v: &Value, field: &str) -> Result<DateTime<Utc>, String> {
    let s = v
        .as_str()
        .ok_or_else(|| format!("{field} must be an RFC3339 timestamp with a timezone"))?;
    DateTime::parse_from_rfc3339(s)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| format!("{field} must be an RFC3339 timestamp with a timezone: {e}"))
}

fn value_to_i64(v: &Value) -> Option<i64> {
    if let Some(i) = v.as_i64() {
        return Some(i);
    }
    if let Some(u) = v.as_u64() {
        return i64::try_from(u).ok();
    }
    if let Some(f) = v.as_f64() {
        if f.is_finite() && f.fract() == 0.0 && f >= (i64::MIN as f64) && f < 9223372036854775808.0 {
            return Some(f as i64);
        }
    }
    None
}

fn value_to_bool(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().map(|f| f != 0.0).unwrap_or(false),
        Value::String(s) => matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1"),
        _ => false,
    }
}

fn check_optional_nonneg_num(
    update: &Map<String, Value>,
    name: &str,
    key: &str,
    max_val: f64,
) -> Result<(), String> {
    let Some(v) = update.get(key) else {
        return Ok(());
    };
    if v.is_null() {
        return Ok(());
    }
    let num = v
        .as_f64()
        .ok_or_else(|| format!("{name} must be a valid number"))?;
    if !num.is_finite() || num < 0.0 || num > max_val {
        return Err(format!("{name} must be a valid non-negative number: {v}"));
    }
    Ok(())
}

fn apply_map_update_tx(
    tx: &Transaction<'_>,
    client_uuid: &str,
    updates: &Map<String, Value>,
    allowed: &[&str],
    now_str: &str,
) -> Result<usize, rusqlite::Error> {
    apply_map_update_tx_with_match(tx, client_uuid, updates, allowed, now_str, None)
}

fn apply_map_update_tx_with_match(
    tx: &Transaction<'_>,
    client_uuid: &str,
    updates: &Map<String, Value>,
    allowed: &[&str],
    now_str: &str,
    match_expired_at: Option<DateTime<Utc>>,
) -> Result<usize, rusqlite::Error> {
    let mut set_clauses: Vec<String> = Vec::new();
    let mut bound: Vec<rusqlite::types::Value> = Vec::new();

    for &col in allowed {
        if let Some(val) = updates.get(col) {
            let quoted = if col == "group" { "\"group\"" } else { col };
            bound.push(json_to_sql_value(val));
            set_clauses.push(format!("{quoted} = ?{}", bound.len()));
        }
    }
    bound.push(rusqlite::types::Value::Text(now_str.to_string()));
    set_clauses.push(format!("updated_at = ?{}", bound.len()));

    if let Some(match_exp) = match_expired_at {
        // Parse the stored expired_at text as a UTC timestamp inside the transaction so Go GORM
        // and Rust text representations (e.g. offset/fractional-second differences) compare equal.
        let cur_raw: Option<Option<String>> = tx
            .query_row(
                "SELECT expired_at FROM clients WHERE uuid = ?1",
                params![client_uuid],
                |r| r.get(0),
            )
            .optional()?;
        let cur_dt = cur_raw
            .flatten()
            .filter(|s| !s.trim().is_empty())
            .map(|s| parse_db_time(Some(s)));
        if cur_dt != Some(match_exp) {
            return Ok(0);
        }
    }
    bound.push(rusqlite::types::Value::Text(client_uuid.to_string()));
    let uuid_idx = bound.len();
    let sql = format!(
        "UPDATE clients SET {} WHERE uuid = ?{uuid_idx}",
        set_clauses.join(", ")
    );
    let refs: Vec<&dyn rusqlite::ToSql> = bound.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
    tx.execute(&sql, refs.as_slice())
}

fn json_to_sql_value(v: &Value) -> rusqlite::types::Value {
    match v {
        Value::Null => rusqlite::types::Value::Null,
        Value::Bool(b) => rusqlite::types::Value::Integer(i64::from(*b)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                rusqlite::types::Value::Integer(i)
            } else if let Some(u) = n.as_u64().and_then(|u| i64::try_from(u).ok()) {
                rusqlite::types::Value::Integer(u)
            } else if let Some(f) = n.as_f64() {
                rusqlite::types::Value::Real(f)
            } else {
                rusqlite::types::Value::Null
            }
        }
        Value::String(s) => rusqlite::types::Value::Text(s.clone()),
        other => rusqlite::types::Value::Text(other.to_string()),
    }
}

struct OrderRow {
    uuid: String,
    region: String,
    region_override: String,
    group: String,
    weight: i32,
}

impl OrderRow {
    fn effective_region(&self) -> &str {
        if !self.region_override.is_empty() {
            &self.region_override
        } else {
            &self.region
        }
    }
}

fn place_client_after_region_peers(
    tx: &Transaction<'_>,
    client_uuid: &str,
    region: &str,
) -> Result<(), rusqlite::Error> {
    let mut ordered = Vec::new();
    {
        let mut stmt = tx.prepare(
            "SELECT uuid, region, region_override, \"group\", weight
             FROM clients ORDER BY weight ASC, created_at ASC, uuid ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(OrderRow {
                uuid: r.get(0)?,
                region: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                region_override: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                group: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                weight: r.get::<_, Option<i32>>(4)?.unwrap_or(0),
            })
        })?;
        for r in rows {
            ordered.push(r?);
        }
    }
    let Some(idx) = ordered.iter().position(|r| r.uuid == client_uuid) else {
        return Ok(());
    };
    let orig_uuids: Vec<String> = ordered.iter().map(|r| r.uuid.clone()).collect();
    let moving = ordered.remove(idx);
    let mut insert_at: Option<usize> = None;
    for (i, item) in ordered.iter().enumerate() {
        if item.group == moving.group && item.effective_region() == region {
            insert_at = Some(i + 1);
        }
    }
    let Some(pos) = insert_at else {
        return Ok(());
    };
    ordered.insert(pos, moving);
    let changed = ordered
        .iter()
        .enumerate()
        .any(|(w, r)| r.uuid != orig_uuids[w] || r.weight != w as i32);
    if !changed {
        return Ok(());
    }
    for (w, r) in ordered.iter().enumerate() {
        if r.weight != w as i32 {
            tx.execute(
                "UPDATE clients SET weight = ?1 WHERE uuid = ?2",
                params![w as i32, r.uuid],
            )?;
        }
    }
    Ok(())
}

fn apply_client_deployment_statuses(
    conn: &Connection,
    clients: &mut [Client],
) -> Result<(), rusqlite::Error> {
    if clients.is_empty() {
        return Ok(());
    }
    let mut stmt = conn.prepare("SELECT client, delivery_status FROM client_deployment_profiles")?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Option<String>>(1)?.unwrap_or_default(),
        ))
    })?;
    let mut map = HashMap::new();
    for r in rows {
        let (cid, raw_status) = r?;
        let status = if raw_status.is_empty() {
            DEPLOYMENT_DELIVERY_SAVED.to_string()
        } else {
            raw_status
        };
        if matches!(
            status.as_str(),
            DEPLOYMENT_DELIVERY_SAVED
                | DEPLOYMENT_DELIVERY_SENT
                | DEPLOYMENT_DELIVERY_APPLIED
                | DEPLOYMENT_DELIVERY_FAILED
        ) {
            map.insert(cid, status);
        }
    }
    for c in clients {
        if let Some(st) = map.get(&c.uuid) {
            c.deployment_status = st.clone();
        }
    }
    Ok(())
}

const CLIENT_COLUMNS: &str = "
    uuid, token, previous_token, previous_token_expires_at, name,
    cpu_name, virtualization, arch, cpu_cores, cpu_physical_cores,
    os, kernel_version, gpu_name, ipv4, ipv6,
    region, region_override, remark, public_remark, mem_total,
    swap_total, disk_total, version, weight, price,
    billing_cycle, auto_renewal, currency, expired_at, expiry_timezone,
    \"group\", tags, bandwidth, hidden, remote_protocol,
    remote_control_enabled, remote_control_protected, mcp_full, mcp_full_version, firewall,
    firewall_version, service_protection, service_protection_version, traffic_limit, traffic_limit_type,
    traffic_reset_day, traffic_reset_time, traffic_reset_timezone, traffic_reset_allowance, traffic_reset_cycle,
    created_at, updated_at
";

/// Load all clients keyed by UUID with sensitive auth tokens stripped (for notification list preloads).
pub fn load_sanitized_clients_map(db: &DbCore) -> HashMap<String, Client> {
    db.with_conn(|conn| {
        let sql = format!("SELECT {CLIENT_COLUMNS} FROM clients");
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], scan_client_row)?;
        let mut map = HashMap::new();
        for r in rows {
            let mut c = r?;
            c.token.clear();
            c.previous_token.clear();
            c.previous_token_expires_at = None;
            map.insert(c.uuid.clone(), c);
        }
        Ok(map)
    })
    .unwrap_or_default()
}

fn scan_client_row(r: &Row<'_>) -> Result<Client, rusqlite::Error> {
    Ok(Client {
        uuid: r.get(0)?,
        token: r.get(1)?,
        previous_token: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
        previous_token_expires_at: parse_db_time_opt(r.get(3)?),
        name: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        cpu_name: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
        virtualization: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
        arch: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
        cpu_cores: r.get::<_, Option<i32>>(8)?.unwrap_or(0),
        cpu_physical_cores: r.get::<_, Option<i32>>(9)?.unwrap_or(0),
        os: r.get::<_, Option<String>>(10)?.unwrap_or_default(),
        kernel_version: r.get::<_, Option<String>>(11)?.unwrap_or_default(),
        gpu_name: r.get::<_, Option<String>>(12)?.unwrap_or_default(),
        ipv4: r.get::<_, Option<String>>(13)?.unwrap_or_default(),
        ipv6: r.get::<_, Option<String>>(14)?.unwrap_or_default(),
        region: r.get::<_, Option<String>>(15)?.unwrap_or_default(),
        region_override: r.get::<_, Option<String>>(16)?.unwrap_or_default(),
        remark: r.get::<_, Option<String>>(17)?.unwrap_or_default(),
        public_remark: r.get::<_, Option<String>>(18)?.unwrap_or_default(),
        mem_total: r.get::<_, Option<i64>>(19)?.unwrap_or(0),
        swap_total: r.get::<_, Option<i64>>(20)?.unwrap_or(0),
        disk_total: r.get::<_, Option<i64>>(21)?.unwrap_or(0),
        version: r.get::<_, Option<String>>(22)?.unwrap_or_default(),
        weight: r.get::<_, Option<i32>>(23)?.unwrap_or(0),
        price: r.get::<_, Option<f64>>(24)?.unwrap_or(0.0),
        billing_cycle: r.get::<_, Option<i32>>(25)?.unwrap_or(0),
        auto_renewal: r.get::<_, Option<i64>>(26)?.unwrap_or(0) != 0,
        currency: r
            .get::<_, Option<String>>(27)?
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "$".to_string()),
        expired_at: parse_db_time_opt(r.get(28)?),
        expiry_timezone: r
            .get::<_, Option<String>>(29)?
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| expiry::DEFAULT_TIMEZONE.to_string()),
        group: r.get::<_, Option<String>>(30)?.unwrap_or_default(),
        tags: r.get::<_, Option<String>>(31)?.unwrap_or_default(),
        bandwidth: r.get::<_, Option<String>>(32)?.unwrap_or_default(),
        hidden: r.get::<_, Option<i64>>(33)?.unwrap_or(0) != 0,
        remote_protocol: r.get::<_, Option<i32>>(34)?.unwrap_or(0),
        remote_control_enabled: r.get::<_, Option<i64>>(35)?.unwrap_or(0) != 0,
        remote_control_protected: r.get::<_, Option<i64>>(36)?.unwrap_or(0) != 0,
        mcp_full: r.get::<_, Option<i64>>(37)?.unwrap_or(0) != 0,
        mcp_full_version: r.get::<_, Option<i32>>(38)?.unwrap_or(0),
        firewall: r.get::<_, Option<i64>>(39)?.unwrap_or(0) != 0,
        firewall_version: r.get::<_, Option<i32>>(40)?.unwrap_or(0),
        service_protection: r.get::<_, Option<i64>>(41)?.unwrap_or(0) != 0,
        service_protection_version: r.get::<_, Option<i32>>(42)?.unwrap_or(0),
        traffic_limit: r.get::<_, Option<i64>>(43)?.unwrap_or(0),
        traffic_limit_type: r
            .get::<_, Option<String>>(44)?
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "sum".to_string()),
        traffic_reset_day: r.get::<_, Option<i32>>(45)?,
        traffic_reset_time: r
            .get::<_, Option<String>>(46)?
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| trafficreset::DEFAULT_TIME.to_string()),
        traffic_reset_timezone: r
            .get::<_, Option<String>>(47)?
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| trafficreset::DEFAULT_TIMEZONE.to_string()),
        traffic_reset_allowance: r.get::<_, Option<i64>>(48)?.unwrap_or(0),
        traffic_reset_cycle: r.get::<_, Option<String>>(49)?.unwrap_or_default(),
        effective_traffic_limit: 0,
        effective_traffic_type: String::new(),
        deployment_status: String::new(),
        created_at: parse_db_time(r.get(50)?),
        updated_at: parse_db_time(r.get(51)?),
    })
}
