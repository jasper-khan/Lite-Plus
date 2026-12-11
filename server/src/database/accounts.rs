use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration as StdDuration, Instant};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use chrono::{DateTime, Datelike, Duration, Utc};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use image::{ImageFormat, Luma};
use qrcode::QrCode;
use rusqlite::{params, OptionalExtension};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::database::config::{self, ConfigStore};
use crate::database::dbcore::{format_db_time, parse_db_time, DbCore};
use crate::database::models::{Session, User};
use crate::utils::{instancekey, random, secretcrypt};

const LEGACY_PASSWORD_SALT: &str = "06Wm4Jv1Hkxx";
const ARGON_TIME: u32 = 3;
const ARGON_MEMORY: u32 = 32 * 1024;
const ARGON_THREADS: u32 = 1;
const ARGON_KEY_LEN: usize = 32;
const ARGON_SALT_LEN: usize = 16;
const ARGON_PREFIX: &str = "$argon2id$";

const ARGON_MAX_MEMORY: u32 = 64 * 1024;
const ARGON_MAX_TIME: u32 = 8;
const ARGON_MAX_THREADS: u32 = 4;
const ARGON_MAX_KEY_LEN: usize = 64;

pub const DEFAULT_SESSION_TTL_SECONDS: i64 = 86400;
pub const MIN_SESSION_TTL_SECONDS: i64 = 60;
pub const MAX_SESSION_TTL_SECONDS: i64 = 30 * 24 * 60 * 60;

pub const PASSKEY_THROTTLE_BUCKET: &str = "passkey";
pub const PASSKEY_OPTIONS_BUCKET: &str = "passkey-options";
pub const PASSKEY_OPTIONS_MAX_REQUESTS: usize = 20;

const LOGIN_LIMIT_WINDOW: StdDuration = StdDuration::from_secs(3 * 60);
const LOGIN_LIMIT_MAX_FAILURES: usize = 5;
const LOGIN_LIMIT_CAPACITY: usize = 4096;
const LOGIN_LIMIT_PRUNE_EVERY_OPS: usize = 256;
const LOGIN_LIMIT_PRUNE_MIN_AGE: StdDuration = StdDuration::from_secs(60);

const AUTH_CACHE_TTL: StdDuration = StdDuration::from_secs(15);
const AUTH_CACHE_MAX_ITEMS: usize = 512;

pub const TWO_FACTOR_ISSUER: &str = "Lite-Plus";

const ALLOWED_LANGUAGES: &[&str] = &["en-US", "zh-CN", "zh-TW", "ja-JP", "id-ID"];
const ALLOWED_COLORS: &[&str] = &[
    "gray", "gold", "bronze", "brown", "yellow", "amber", "orange", "tomato", "red", "ruby",
    "crimson", "pink", "plum", "purple", "violet", "iris", "indigo", "blue", "cyan", "teal",
    "jade", "green", "grass", "lime", "mint", "sky",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountError {
    PasswordBusy,
    PasswordInvalid,
    PasswordTooShort,
    PasswordTooWeak,
    SessionExpired,
    TwoFactorInvalid,
    TwoFactorClosed,
    TwoFactorAlreadyEnabled,
    NotFound(String),
    InvalidInput(String),
    Internal(String),
}

impl std::fmt::Display for AccountError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PasswordBusy => write!(f, "系统繁忙，请稍后重试"),
            Self::PasswordInvalid => write!(f, "invalid credentials"),
            Self::PasswordTooShort => write!(f, "Password must be at least 8 characters long"),
            Self::PasswordTooWeak => {
                write!(f, "Password must contain uppercase, lowercase, and a number")
            }
            Self::SessionExpired => write!(f, "session expired"),
            Self::TwoFactorInvalid => write!(f, "Invalid 2FA code"),
            Self::TwoFactorClosed => write!(f, "2FA is unavailable"),
            Self::TwoFactorAlreadyEnabled => {
                write!(f, "2FA is already enabled; disable it first")
            }
            Self::NotFound(s) => write!(f, "{s}"),
            Self::InvalidInput(s) => write!(f, "{s}"),
            Self::Internal(s) => write!(f, "{s}"),
        }
    }
}

pub fn validate_new_password(password: &str) -> Result<(), AccountError> {
    if password.chars().count() < 8 {
        return Err(AccountError::PasswordTooShort);
    }
    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    for c in password.chars() {
        if c.is_lowercase() {
            has_lower = true;
        } else if c.is_uppercase() {
            has_upper = true;
        } else if c.is_numeric() {
            has_digit = true;
        }
    }
    if !has_lower || !has_upper || !has_digit {
        return Err(AccountError::PasswordTooWeak);
    }
    Ok(())
}

pub fn normalize_session_ttl_seconds(value: i64) -> i64 {
    if !(MIN_SESSION_TTL_SECONDS..=MAX_SESSION_TTL_SECONDS).contains(&value) {
        DEFAULT_SESSION_TTL_SECONDS
    } else {
        value
    }
}

struct LoginBucket {
    window_start: Instant,
    failures: usize,
}

struct LoginLimiter {
    by_pair: HashMap<String, LoginBucket>,
    ops: usize,
    last_prune: Option<Instant>,
}

impl Default for LoginLimiter {
    fn default() -> Self {
        Self {
            by_pair: HashMap::new(),
            ops: 0,
            last_prune: None,
        }
    }
}

impl LoginLimiter {
    fn key(ip: &str, username: &str) -> String {
        format!("{ip}\x1f{username}")
    }

    fn is_throttled(&mut self, ip: &str, username: &str, max: usize) -> bool {
        if ip.is_empty() || username.is_empty() {
            return false;
        }
        let now = Instant::now();
        self.ops += 1;
        self.maybe_prune(now, false);
        let k = Self::key(ip, username);
        let Some(bucket) = self.by_pair.get(&k) else {
            return false;
        };
        if now.duration_since(bucket.window_start) > LOGIN_LIMIT_WINDOW {
            self.by_pair.remove(&k);
            return false;
        }
        bucket.failures >= max
    }

    fn record_failure(&mut self, ip: &str, username: &str) {
        if ip.is_empty() || username.is_empty() {
            return;
        }
        let now = Instant::now();
        self.ops += 1;
        let k = Self::key(ip, username);
        match self.by_pair.get_mut(&k) {
            Some(b) if now.duration_since(b.window_start) <= LOGIN_LIMIT_WINDOW => {
                b.failures += 1;
            }
            _ => {
                self.by_pair.insert(
                    k,
                    LoginBucket {
                        window_start: now,
                        failures: 1,
                    },
                );
            }
        }
        if self.by_pair.len() > LOGIN_LIMIT_CAPACITY {
            self.prune(now);
            while self.by_pair.len() > LOGIN_LIMIT_CAPACITY {
                if let Some(oldest) = self
                    .by_pair
                    .iter()
                    .min_by_key(|(_, b)| b.window_start)
                    .map(|(k, _)| k.clone())
                {
                    self.by_pair.remove(&oldest);
                } else {
                    break;
                }
            }
            self.last_prune = Some(now);
            self.ops = 0;
            return;
        }
        self.maybe_prune(now, false);
    }

    fn clear(&mut self, ip: &str, username: &str) {
        if ip.is_empty() || username.is_empty() {
            return;
        }
        self.by_pair.remove(&Self::key(ip, username));
    }

    fn maybe_prune(&mut self, now: Instant, force: bool) {
        if !force {
            match self.last_prune {
                None => {
                    self.last_prune = Some(now);
                    if self.ops < LOGIN_LIMIT_PRUNE_EVERY_OPS {
                        return;
                    }
                }
                Some(last) => {
                    if self.ops < LOGIN_LIMIT_PRUNE_EVERY_OPS
                        && now.duration_since(last) < LOGIN_LIMIT_PRUNE_MIN_AGE
                    {
                        return;
                    }
                }
            }
        }
        self.prune(now);
        self.last_prune = Some(now);
        self.ops = 0;
    }

    fn prune(&mut self, now: Instant) {
        self.by_pair
            .retain(|_, b| now.duration_since(b.window_start) <= LOGIN_LIMIT_WINDOW);
    }
}

struct CachedSession {
    record: Session,
    expires_at: Instant,
}

struct CachedUser {
    user: User,
    expires_at: Instant,
}

#[derive(Default)]
struct AuthReadCache {
    gen: u64,
    sessions: HashMap<String, CachedSession>,
    users: HashMap<String, CachedUser>,
}

pub type SecurityListener = Arc<dyn Fn(&str) + Send + Sync>;

pub struct Argon2SlotGuard<'a> {
    slot: &'a AtomicBool,
}

impl Drop for Argon2SlotGuard<'_> {
    fn drop(&mut self) {
        self.slot.store(false, Ordering::Release);
    }
}

pub struct AccountService {
    db: Arc<DbCore>,
    config: Arc<ConfigStore>,
    argon2_busy: AtomicBool,
    login_limiter: Mutex<LoginLimiter>,
    auth_cache: RwLock<AuthReadCache>,
    security_epochs: Mutex<HashMap<String, u64>>,
    security_listeners: Mutex<Vec<SecurityListener>>,
}

impl AccountService {
    pub fn new(db: Arc<DbCore>, config: Arc<ConfigStore>) -> Self {
        Self {
            db,
            config,
            argon2_busy: AtomicBool::new(false),
            login_limiter: Mutex::new(LoginLimiter::default()),
            auth_cache: RwLock::new(AuthReadCache::default()),
            security_epochs: Mutex::new(HashMap::new()),
            security_listeners: Mutex::new(Vec::new()),
        }
    }

    pub fn try_acquire_argon2(&self) -> Option<Argon2SlotGuard<'_>> {
        if self
            .argon2_busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            Some(Argon2SlotGuard {
                slot: &self.argon2_busy,
            })
        } else {
            None
        }
    }

    pub fn hash_passwd(&self, passwd: &str) -> Result<String, AccountError> {
        let _guard = self
            .try_acquire_argon2()
            .ok_or(AccountError::PasswordBusy)?;
        let salt = random::random_bytes(ARGON_SALT_LEN);
        let params = Params::new(ARGON_MEMORY, ARGON_TIME, ARGON_THREADS, Some(ARGON_KEY_LEN))
            .map_err(|e| AccountError::Internal(e.to_string()))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = [0u8; ARGON_KEY_LEN];
        argon2
            .hash_password_into(passwd.as_bytes(), &salt, &mut out)
            .map_err(|e| AccountError::Internal(e.to_string()))?;
        Ok(format!(
            "{ARGON_PREFIX}v=19$m={ARGON_MEMORY},t={ARGON_TIME},p={ARGON_THREADS}${}${}",
            STANDARD_NO_PAD.encode(&salt),
            STANDARD_NO_PAD.encode(&out)
        ))
    }

    pub fn verify_password_limited(
        &self,
        passwd: &str,
        encoded: &str,
    ) -> Result<bool, AccountError> {
        if encoded.starts_with(ARGON_PREFIX) {
            let _guard = self
                .try_acquire_argon2()
                .ok_or(AccountError::PasswordBusy)?;
            Ok(verify_argon2id(passwd, encoded))
        } else {
            let legacy = hash_legacy_sha256(passwd);
            Ok(legacy.as_bytes().ct_eq(encoded.as_bytes()).into())
        }
    }

    pub fn login_throttled(&self, ip: &str, username: &str) -> bool {
        self.login_limiter
            .lock()
            .unwrap()
            .is_throttled(ip, username, LOGIN_LIMIT_MAX_FAILURES)
    }

    pub fn login_request_throttled(&self, ip: &str, bucket: &str, max: usize) -> bool {
        let limit = if max == 0 {
            LOGIN_LIMIT_MAX_FAILURES
        } else {
            max
        };
        self.login_limiter
            .lock()
            .unwrap()
            .is_throttled(ip, bucket, limit)
    }

    pub fn record_login_failure(&self, ip: &str, username: &str) {
        self.login_limiter
            .lock()
            .unwrap()
            .record_failure(ip, username);
    }

    pub fn clear_login_failures(&self, ip: &str, username: &str) {
        self.login_limiter.lock().unwrap().clear(ip, username);
    }

    pub fn user_security_epoch(&self, user_uuid: &str) -> u64 {
        *self
            .security_epochs
            .lock()
            .unwrap()
            .get(user_uuid)
            .unwrap_or(&0)
    }

    pub fn add_user_security_listener(&self, listener: SecurityListener) {
        self.security_listeners.lock().unwrap().push(listener);
    }

    pub fn notify_user_security_changed(&self, user_uuid: &str) {
        self.invalidate_all_auth_cache();
        {
            let mut epochs = self.security_epochs.lock().unwrap();
            let entry = epochs.entry(user_uuid.to_string()).or_insert(0);
            *entry = entry.wrapping_add(1);
        }
        let listeners = self.security_listeners.lock().unwrap().clone();
        for listener in listeners {
            listener(user_uuid);
        }
    }

    pub fn invalidate_user_cache(&self, uuid: &str) {
        if uuid.is_empty() {
            return;
        }
        let mut cache = self.auth_cache.write().unwrap();
        cache.gen = cache.gen.wrapping_add(1);
        cache.users.remove(uuid);
    }

    pub fn invalidate_session_cache(&self, plain_or_hash: &str) {
        if plain_or_hash.is_empty() {
            return;
        }
        let key = session_lookup_key(plain_or_hash);
        let mut cache = self.auth_cache.write().unwrap();
        cache.gen = cache.gen.wrapping_add(1);
        cache.sessions.remove(&key);
        cache.sessions.remove(plain_or_hash);
    }

    pub fn invalidate_all_session_cache(&self) {
        let mut cache = self.auth_cache.write().unwrap();
        cache.gen = cache.gen.wrapping_add(1);
        cache.sessions.clear();
    }

    pub fn invalidate_all_auth_cache(&self) {
        let mut cache = self.auth_cache.write().unwrap();
        cache.gen = cache.gen.wrapping_add(1);
        cache.sessions.clear();
        cache.users.clear();
    }

    pub fn session_ttl_seconds(&self) -> i64 {
        let raw = self
            .config
            .get_i64(config::SESSION_TTL_SECONDS_KEY, DEFAULT_SESSION_TTL_SECONDS);
        normalize_session_ttl_seconds(raw)
    }

    pub fn session_ttl(&self) -> Duration {
        Duration::seconds(self.session_ttl_seconds())
    }

    pub fn create_account(&self, username: &str, passwd: &str) -> Result<User, AccountError> {
        let hashed = self.hash_passwd(passwd)?;
        let now = Utc::now();
        let now_str = format_db_time(now);
        let user = User {
            uuid: uuid::Uuid::new_v4().to_string(),
            username: username.to_string(),
            passwd: hashed,
            sso_type: String::new(),
            sso_id: String::new(),
            two_factor: String::new(),
            two_factor_counter: 0,
            language: String::new(),
            color: String::new(),
            avatar_version: String::new(),
            created_at: now,
            updated_at: now,
        };
        self.db
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO users (uuid, username, passwd, sso_type, sso_id, two_factor, two_factor_counter, language, color, avatar_version, created_at, updated_at)
                     VALUES (?1, ?2, ?3, '', '', '', 0, '', '', '', ?4, ?4)",
                    params![user.uuid, user.username, user.passwd, now_str],
                )?;
                Ok(())
            })
            .map_err(AccountError::Internal)?;
        Ok(user)
    }

    pub fn delete_account_by_username(&self, username: &str) -> Result<(), AccountError> {
        let res = self
            .db
            .with_conn(|conn| {
                conn.execute("DELETE FROM users WHERE username = ?1", params![username])?;
                Ok(())
            })
            .map_err(AccountError::Internal);
        self.invalidate_all_auth_cache();
        res
    }

    pub fn authenticate_password(
        &self,
        username: &str,
        passwd: &str,
        client_ip: &str,
    ) -> Result<String, AccountError> {
        if self.login_throttled(client_ip, username) {
            return Err(AccountError::PasswordBusy);
        }
        let user = match self.get_user_by_username(username) {
            Ok(u) => u,
            Err(_) => {
                self.record_login_failure(client_ip, username);
                return Err(AccountError::PasswordInvalid);
            }
        };
        let ok = self.verify_password_limited(passwd, &user.passwd)?;
        if !ok {
            self.record_login_failure(client_ip, username);
            return Err(AccountError::PasswordInvalid);
        }
        self.maybe_upgrade_legacy_password(&user.uuid, passwd, &user.passwd);
        Ok(user.uuid)
    }

    pub fn verify_password_for_uuid(&self, uuid: &str, passwd: &str) -> Result<(), AccountError> {
        if uuid.is_empty() || passwd.is_empty() {
            return Err(AccountError::PasswordInvalid);
        }
        let user = self
            .get_user_by_uuid(uuid)
            .map_err(|_| AccountError::PasswordInvalid)?;
        if user.passwd.is_empty() {
            return Err(AccountError::PasswordInvalid);
        }
        let ok = self.verify_password_limited(passwd, &user.passwd)?;
        if !ok {
            return Err(AccountError::PasswordInvalid);
        }
        self.maybe_upgrade_legacy_password(uuid, passwd, &user.passwd);
        Ok(())
    }

    fn maybe_upgrade_legacy_password(&self, uuid: &str, passwd: &str, encoded: &str) {
        if encoded.is_empty() || encoded.starts_with(ARGON_PREFIX) {
            return;
        }
        if let Ok(hashed) = self.hash_passwd(passwd) {
            let now = format_db_time(Utc::now());
            let _ = self.db.with_conn(|conn| {
                conn.execute(
                    "UPDATE users SET passwd = ?1, updated_at = ?2 WHERE uuid = ?3",
                    params![hashed, now, uuid],
                )?;
                Ok(())
            });
            self.invalidate_user_cache(uuid);
        }
    }

    pub fn force_reset_password(&self, username: &str, passwd: &str) -> Result<(), AccountError> {
        let hashed = self.hash_passwd(passwd)?;
        let now_str = format_db_time(Utc::now());
        let owner_uuid = self
            .db
            .with_conn_mut(|conn| {
                let tx = conn.transaction()?;
                let owner: Option<String> = tx
                    .query_row(
                        "SELECT uuid FROM users WHERE username = ?1",
                        params![username],
                        |r| r.get(0),
                    )
                    .optional()?;
                let Some(owner_uuid) = owner else {
                    return Err(rusqlite::Error::QueryReturnedNoRows);
                };
                tx.execute(
                    "UPDATE users SET passwd = ?1, updated_at = ?2 WHERE uuid = ?3",
                    params![hashed, now_str, owner_uuid],
                )?;
                let mut lease_ids = Vec::new();
                {
                    let mut st = tx.prepare(
                        "SELECT id FROM mcp_leases WHERE owner_user_uuid = ?1 AND status = 'active' AND revoked_at IS NULL",
                    )?;
                    let rows = st.query_map(params![owner_uuid], |r| r.get::<_, String>(0))?;
                    for id in rows {
                        lease_ids.push(id?);
                    }
                }
                for id in &lease_ids {
                    tx.execute(
                        "UPDATE mcp_leases SET status = 'revoked', revoked_at = ?1, revocation_reason = 'user_security' WHERE id = ?2",
                        params![now_str, id],
                    )?;
                    tx.execute(
                        "UPDATE mcp_tokens SET used = 1, expires_at = ?1 WHERE lease_id = ?2",
                        params![now_str, id],
                    )?;
                }
                tx.commit()?;
                Ok(owner_uuid)
            })
            .map_err(|e| AccountError::NotFound(format!("无法找到用户名: {e}")))?;

        self.notify_user_security_changed(&owner_uuid);
        Ok(())
    }

    pub fn first_user(&self) -> Result<Option<User>, AccountError> {
        self.db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT uuid, username, passwd, sso_type, sso_id, two_factor, two_factor_counter, language, color, avatar_version, created_at, updated_at FROM users LIMIT 1",
                    [],
                    row_to_user,
                )
                .optional()
            })
            .map_err(AccountError::Internal)
    }

    pub fn get_user_by_username(&self, username: &str) -> Result<User, AccountError> {
        self.db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT uuid, username, passwd, sso_type, sso_id, two_factor, two_factor_counter, language, color, avatar_version, created_at, updated_at FROM users WHERE username = ?1",
                    params![username],
                    row_to_user,
                )
            })
            .map_err(|e| AccountError::NotFound(format!("user not found: {e}")))
    }

    pub fn get_user_by_uuid(&self, uuid: &str) -> Result<User, AccountError> {
        let now = Instant::now();
        let gen = {
            let cache = self.auth_cache.read().unwrap();
            if let Some(entry) = cache.users.get(uuid) {
                if now < entry.expires_at {
                    return Ok(entry.user.clone());
                }
            }
            cache.gen
        };
        let user = self
            .db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT uuid, username, passwd, sso_type, sso_id, two_factor, two_factor_counter, language, color, avatar_version, created_at, updated_at FROM users WHERE uuid = ?1",
                    params![uuid],
                    row_to_user,
                )
            })
            .map_err(|_| AccountError::NotFound(format!("user not found: {uuid}")))?;

        let mut cache = self.auth_cache.write().unwrap();
        if cache.gen == gen {
            if cache.users.len() >= AUTH_CACHE_MAX_ITEMS {
                cache.users.retain(|_, e| now < e.expires_at);
                if cache.users.len() >= AUTH_CACHE_MAX_ITEMS {
                    cache.users.clear();
                }
            }
            cache.users.insert(
                uuid.to_string(),
                CachedUser {
                    user: user.clone(),
                    expires_at: now + AUTH_CACHE_TTL,
                },
            );
        }
        Ok(user)
    }

    pub fn get_user_by_sso(&self, sso_id: &str) -> Result<User, AccountError> {
        self.db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT uuid, username, passwd, sso_type, sso_id, two_factor, two_factor_counter, language, color, avatar_version, created_at, updated_at FROM users WHERE sso_id = ?1",
                    params![sso_id],
                    row_to_user,
                )
            })
            .map_err(|_| AccountError::NotFound(format!("用户不存在：{sso_id}")))
    }

    pub fn bind_external_account(&self, uuid: &str, sso_id: &str) -> Result<(), AccountError> {
        let now = format_db_time(Utc::now());
        self.db
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE users SET sso_id = ?1, updated_at = ?2 WHERE uuid = ?3",
                    params![sso_id, now, uuid],
                )?;
                Ok(())
            })
            .map_err(AccountError::Internal)?;
        self.invalidate_user_cache(uuid);
        Ok(())
    }

    pub fn unbind_external_account(&self, uuid: &str) -> Result<(), AccountError> {
        let now = format_db_time(Utc::now());
        self.db
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE users SET sso_id = '', updated_at = ?1 WHERE uuid = ?2",
                    params![now, uuid],
                )?;
                Ok(())
            })
            .map_err(AccountError::Internal)?;
        self.invalidate_user_cache(uuid);
        Ok(())
    }

    pub fn update_user(
        &self,
        uuid: &str,
        name: Option<&str>,
        password: Option<&str>,
        sso_type: Option<&str>,
    ) -> Result<(), AccountError> {
        let _ = self.get_user_by_uuid(uuid)?;
        let hashed = match password {
            Some(p) => Some(self.hash_passwd(p)?),
            None => None,
        };
        let now = format_db_time(Utc::now());
        self.db
            .with_conn_mut(|conn| {
                let tx = conn.transaction()?;
                if let Some(n) = name {
                    tx.execute(
                        "UPDATE users SET username = ?1, updated_at = ?2 WHERE uuid = ?3",
                        params![n, now, uuid],
                    )?;
                }
                if let Some(ref h) = hashed {
                    tx.execute(
                        "UPDATE users SET passwd = ?1, updated_at = ?2 WHERE uuid = ?3",
                        params![h, now, uuid],
                    )?;
                }
                if let Some(st) = sso_type {
                    tx.execute(
                        "UPDATE users SET sso_type = ?1, updated_at = ?2 WHERE uuid = ?3",
                        params![st, now, uuid],
                    )?;
                }
                tx.commit()
            })
            .map_err(AccountError::Internal)?;

        self.invalidate_user_cache(uuid);
        if password.is_some() {
            let _ = self.delete_all_sessions();
            self.notify_user_security_changed(uuid);
        }
        Ok(())
    }

    pub fn update_user_preferences(
        &self,
        uuid: &str,
        language: Option<&str>,
        color: Option<&str>,
    ) -> Result<(), AccountError> {
        let uuid = uuid.trim();
        if uuid.is_empty() {
            return Err(AccountError::InvalidInput(
                "user UUID is required".to_string(),
            ));
        }
        let lang = match language {
            Some(l) => {
                let trimmed = l.trim();
                if !ALLOWED_LANGUAGES.contains(&trimmed) {
                    return Err(AccountError::InvalidInput(
                        "unsupported language preference".to_string(),
                    ));
                }
                Some(trimmed.to_string())
            }
            None => None,
        };
        let col = match color {
            Some(c) => {
                let trimmed = c.trim();
                if !ALLOWED_COLORS.contains(&trimmed) {
                    return Err(AccountError::InvalidInput(
                        "unsupported color preference".to_string(),
                    ));
                }
                Some(trimmed.to_string())
            }
            None => None,
        };
        if lang.is_none() && col.is_none() {
            return Err(AccountError::InvalidInput(
                "at least one preference is required".to_string(),
            ));
        }
        let now = format_db_time(Utc::now());
        let rows = self
            .db
            .with_conn(|conn| {
                let mut count = 0usize;
                if let Some(ref l) = lang {
                    count = conn.execute(
                        "UPDATE users SET language = ?1, updated_at = ?2 WHERE uuid = ?3",
                        params![l, now, uuid],
                    )?;
                }
                if let Some(ref c) = col {
                    count = conn.execute(
                        "UPDATE users SET color = ?1, updated_at = ?2 WHERE uuid = ?3",
                        params![c, now, uuid],
                    )?;
                }
                Ok(count)
            })
            .map_err(AccountError::Internal)?;
        if rows == 0 {
            return Err(AccountError::NotFound(format!("user not found: {uuid}")));
        }
        self.invalidate_user_cache(uuid);
        Ok(())
    }

    pub fn update_avatar_version(&self, uuid: &str, version: &str) -> Result<(), AccountError> {
        let now = format_db_time(Utc::now());
        self.db
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE users SET avatar_version = ?1, updated_at = ?2 WHERE uuid = ?3",
                    params![version, now, uuid],
                )?;
                Ok(())
            })
            .map_err(AccountError::Internal)?;
        self.invalidate_user_cache(uuid);
        Ok(())
    }

    // --- Sessions ---

    pub fn create_session(
        &self,
        uuid: &str,
        expires_secs: i64,
        user_agent: &str,
        ip: &str,
        login_method: &str,
    ) -> Result<String, AccountError> {
        let plain = random::generate_random_string(32);
        let hashed = hash_session_token(&plain).map_err(AccountError::Internal)?;
        let now = Utc::now();
        let expires = now + Duration::seconds(expires_secs);
        let now_str = format_db_time(now);
        let exp_str = format_db_time(expires);
        self.db
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO sessions (uuid, session, user_agent, ip, login_method, latest_online, latest_user_agent, latest_ip, expires, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, '', '', ?7, ?6)",
                    params![uuid, hashed, user_agent, ip, login_method, now_str, exp_str],
                )?;
                Ok(())
            })
            .map_err(AccountError::Internal)?;
        Ok(plain)
    }

    pub fn get_all_sessions(&self) -> Result<Vec<Session>, AccountError> {
        self.db
            .with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT uuid, session, user_agent, ip, login_method, latest_online, latest_user_agent, latest_ip, expires, created_at FROM sessions",
                )?;
                let rows = stmt.query_map([], row_to_session)?;
                let mut out = Vec::new();
                for r in rows {
                    out.push(r?);
                }
                Ok(out)
            })
            .map_err(AccountError::Internal)
    }

    fn lookup_session(&self, plain: &str) -> Result<Session, AccountError> {
        let now = Instant::now();
        let cache_key = session_lookup_key(plain);
        let gen = {
            let cache = self.auth_cache.read().unwrap();
            if let Some(entry) = cache.sessions.get(&cache_key) {
                if now < entry.expires_at {
                    return Ok(entry.record.clone());
                }
            }
            cache.gen
        };

        let found: Option<Session> = self
            .db
            .with_conn(|conn| {
                if let Ok(hashed) = hash_session_token(plain) {
                    if let Some(rec) = conn
                        .query_row(
                            "SELECT uuid, session, user_agent, ip, login_method, latest_online, latest_user_agent, latest_ip, expires, created_at FROM sessions WHERE session = ?1",
                            params![hashed],
                            row_to_session,
                        )
                        .optional()?
                    {
                        return Ok(Some(rec));
                    }
                }
                if looks_hashed_session(plain) {
                    return Ok(None);
                }
                conn.query_row(
                    "SELECT uuid, session, user_agent, ip, login_method, latest_online, latest_user_agent, latest_ip, expires, created_at FROM sessions WHERE session = ?1",
                    params![plain],
                    row_to_session,
                )
                .optional()
            })
            .map_err(AccountError::Internal)?;

        let Some(rec) = found else {
            return Err(AccountError::NotFound("session not found".to_string()));
        };

        let mut cache = self.auth_cache.write().unwrap();
        if cache.gen == gen {
            if cache.sessions.len() >= AUTH_CACHE_MAX_ITEMS {
                cache.sessions.retain(|_, e| now < e.expires_at);
                if cache.sessions.len() >= AUTH_CACHE_MAX_ITEMS {
                    cache.sessions.clear();
                }
            }
            cache.sessions.insert(
                cache_key,
                CachedSession {
                    record: rec.clone(),
                    expires_at: now + AUTH_CACHE_TTL,
                },
            );
        }
        Ok(rec)
    }

    pub fn get_session(&self, plain: &str) -> Result<String, AccountError> {
        let rec = self.lookup_session(plain)?;
        if session_inactive(&rec, Utc::now(), self.session_ttl()) {
            let _ = self.delete_session(plain);
            return Err(AccountError::SessionExpired);
        }
        Ok(rec.uuid)
    }

    pub fn get_user_by_session(&self, plain: &str) -> Result<User, AccountError> {
        let uuid = self.get_session(plain)?;
        self.get_user_by_uuid(&uuid)
    }

    pub fn session_still_valid(&self, user_uuid: &str, login_session: &str) -> bool {
        if user_uuid.is_empty() || login_session.is_empty() {
            return false;
        }
        let key = session_lookup_key(login_session);
        let rec: Option<Session> = self
            .db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT s.uuid, s.session, s.user_agent, s.ip, s.login_method, s.latest_online, s.latest_user_agent, s.latest_ip, s.expires, s.created_at
                     FROM sessions s INNER JOIN users u ON u.uuid = s.uuid
                     WHERE s.session = ?1 AND s.uuid = ?2 LIMIT 1",
                    params![key, user_uuid],
                    row_to_session,
                )
                .optional()
            })
            .ok()
            .flatten();
        match rec {
            Some(r) => !session_inactive(&r, Utc::now(), self.session_ttl()),
            None => false,
        }
    }

    pub fn touch_session(
        &self,
        plain: &str,
        user_agent: &str,
        ip: &str,
    ) -> Result<(DateTime<Utc>, i64), AccountError> {
        let ttl_secs = self.session_ttl_seconds();
        let ttl = Duration::seconds(ttl_secs);
        let now = Utc::now();
        let rec = self
            .lookup_session(plain)
            .map_err(|_| AccountError::SessionExpired)?;
        if session_inactive(&rec, now, ttl) {
            return Err(AccountError::SessionExpired);
        }
        let expires = now + ttl;
        let now_str = format_db_time(now);
        let exp_str = format_db_time(expires);
        let hashed = hash_session_token(plain).ok();
        let affected = self
            .db
            .with_conn(|conn| {
                if let Some(ref h) = hashed {
                    if h != plain {
                        return conn.execute(
                            "UPDATE sessions SET expires = ?1, latest_online = ?2, latest_user_agent = ?3, latest_ip = ?4 WHERE session = ?5 OR session = ?6",
                            params![exp_str, now_str, user_agent, ip, h, plain],
                        );
                    }
                }
                conn.execute(
                    "UPDATE sessions SET expires = ?1, latest_online = ?2, latest_user_agent = ?3, latest_ip = ?4 WHERE session = ?5",
                    params![exp_str, now_str, user_agent, ip, rec.session],
                )
            })
            .map_err(AccountError::Internal)?;
        if affected == 0 {
            return Err(AccountError::SessionExpired);
        }
        self.invalidate_session_cache(plain);
        Ok((expires, ttl_secs))
    }

    pub fn delete_session(&self, session: &str) -> Result<(), AccountError> {
        let hashed = hash_session_token(session).ok();
        let res = self
            .db
            .with_conn(|conn| {
                if let Some(ref h) = hashed {
                    if h != session {
                        conn.execute(
                            "DELETE FROM sessions WHERE session = ?1 OR session = ?2",
                            params![h, session],
                        )?;
                        return Ok(());
                    }
                }
                conn.execute("DELETE FROM sessions WHERE session = ?1", params![session])?;
                Ok(())
            })
            .map_err(AccountError::Internal);
        self.invalidate_session_cache(session);
        res
    }

    pub fn delete_other_sessions(
        &self,
        user_uuid: &str,
        keep_session: &str,
    ) -> Result<(), AccountError> {
        if user_uuid.is_empty() {
            return Ok(());
        }
        let hashed = if keep_session.is_empty() {
            None
        } else {
            hash_session_token(keep_session).ok()
        };
        self.db
            .with_conn(|conn| {
                if keep_session.is_empty() {
                    conn.execute("DELETE FROM sessions WHERE uuid = ?1", params![user_uuid])?;
                } else if let Some(ref h) = hashed {
                    if h != keep_session {
                        conn.execute(
                            "DELETE FROM sessions WHERE uuid = ?1 AND session <> ?2 AND session <> ?3",
                            params![user_uuid, h, keep_session],
                        )?;
                    } else {
                        conn.execute(
                            "DELETE FROM sessions WHERE uuid = ?1 AND session <> ?2",
                            params![user_uuid, keep_session],
                        )?;
                    }
                } else {
                    conn.execute(
                        "DELETE FROM sessions WHERE uuid = ?1 AND session <> ?2",
                        params![user_uuid, keep_session],
                    )?;
                }
                Ok(())
            })
            .map_err(AccountError::Internal)?;
        self.notify_user_security_changed(user_uuid);
        Ok(())
    }

    pub fn delete_all_sessions(&self) -> Result<(), AccountError> {
        let res = self
            .db
            .with_conn(|conn| {
                conn.execute("DELETE FROM sessions", [])?;
                Ok(())
            })
            .map_err(AccountError::Internal);
        self.invalidate_all_session_cache();
        res
    }

    pub fn remove_expired_sessions(&self) -> Result<(), AccountError> {
        let now = format_db_time(Utc::now());
        let res = self
            .db
            .with_conn(|conn| {
                conn.execute("DELETE FROM sessions WHERE expires < ?1", params![now])?;
                Ok(())
            })
            .map_err(AccountError::Internal);
        self.invalidate_all_session_cache();
        res
    }

    pub fn cap_legacy_session_expires(&self, ttl: Duration) -> Result<(), AccountError> {
        let now = Utc::now();
        let rows = self.get_all_sessions()?;
        for row in rows {
            let next = capped_session_expires(&row, now, ttl);
            if row.expires != next {
                let next_str = format_db_time(next);
                self.db
                    .with_conn(|conn| {
                        conn.execute(
                            "UPDATE sessions SET expires = ?1 WHERE session = ?2",
                            params![next_str, row.session],
                        )?;
                        Ok(())
                    })
                    .map_err(AccountError::Internal)?;
            }
        }
        self.invalidate_all_session_cache();
        Ok(())
    }

    // --- 2FA (TOTP) ---

    pub fn generate_2fa(&self) -> Result<(String, Vec<u8>), AccountError> {
        let secret_bytes = random::random_bytes(20);
        let secret = BASE32_NOPAD.encode(&secret_bytes);
        let uri = format!(
            "otpauth://totp/{issuer}:lite?algorithm=SHA1&digits=6&issuer={issuer}&period=30&secret={secret}",
            issuer = TWO_FACTOR_ISSUER
        );
        let qr = QrCode::new(uri.as_bytes()).map_err(|e| AccountError::Internal(e.to_string()))?;
        let img = qr
            .render::<Luma<u8>>()
            .min_dimensions(250, 250)
            .max_dimensions(250, 250)
            .build();
        let mut png_bytes = std::io::Cursor::new(Vec::new());
        image::DynamicImage::ImageLuma8(img)
            .write_to(&mut png_bytes, ImageFormat::Png)
            .map_err(|e| AccountError::Internal(e.to_string()))?;
        Ok((secret, png_bytes.into_inner()))
    }

    pub fn enable_2fa(&self, uuid: &str, secret: &str, code: &str) -> Result<(), AccountError> {
        if secret.is_empty() || code.is_empty() {
            return Err(AccountError::TwoFactorInvalid);
        }
        let user = self.get_user_by_uuid(uuid)?;
        if !user.two_factor.is_empty() {
            return Err(AccountError::TwoFactorAlreadyEnabled);
        }
        let counter = matching_totp_counter(secret, code, 0, Utc::now().timestamp())
            .ok_or(AccountError::TwoFactorInvalid)?;
        let encrypted = secretcrypt::encrypt(secret).map_err(AccountError::Internal)?;
        let now = format_db_time(Utc::now());
        let rows = self
            .db
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE users SET two_factor = ?1, two_factor_counter = ?2, updated_at = ?3 WHERE uuid = ?4 AND (two_factor = '' OR two_factor IS NULL)",
                    params![encrypted, counter, now, uuid],
                )
            })
            .map_err(AccountError::Internal)?;
        if rows == 0 {
            return Err(AccountError::TwoFactorAlreadyEnabled);
        }
        self.notify_user_security_changed(uuid);
        Ok(())
    }

    pub fn verify_2fa(&self, uuid: &str, code: &str) -> Result<bool, AccountError> {
        let user = self.get_user_by_uuid(uuid)?;
        if user.two_factor.is_empty() {
            return Ok(false);
        }
        let secret = secretcrypt::decrypt(&user.two_factor)
            .map_err(|_| AccountError::TwoFactorClosed)?;
        let Some(counter) =
            matching_totp_counter(&secret, code, user.two_factor_counter, Utc::now().timestamp())
        else {
            return Ok(false);
        };
        let now = format_db_time(Utc::now());
        let rows = self
            .db
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE users SET two_factor_counter = ?1, updated_at = ?2 WHERE uuid = ?3 AND two_factor_counter < ?1",
                    params![counter, now, uuid],
                )
            })
            .map_err(|_| AccountError::TwoFactorClosed)?;
        if rows == 1 {
            self.invalidate_user_cache(uuid);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn disable_2fa(&self, uuid: &str) -> Result<(), AccountError> {
        let now = format_db_time(Utc::now());
        self.db
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE users SET two_factor = '', two_factor_counter = 0, updated_at = ?1 WHERE uuid = ?2",
                    params![now, uuid],
                )?;
                Ok(())
            })
            .map_err(AccountError::Internal)?;
        self.notify_user_security_changed(uuid);
        Ok(())
    }

    pub fn disable_all_2fa(&self) -> Result<(), AccountError> {
        let now = format_db_time(Utc::now());
        self.db
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE users SET two_factor = '', two_factor_counter = 0, updated_at = ?1 WHERE two_factor != ''",
                    params![now],
                )?;
                Ok(())
            })
            .map_err(AccountError::Internal)?;
        self.invalidate_all_auth_cache();
        Ok(())
    }

    pub fn migrate_stored_secrets(&self) -> Result<(), AccountError> {
        let users: Vec<(String, String)> = self
            .db
            .with_conn(|conn| {
                let mut st = conn.prepare("SELECT uuid, COALESCE(two_factor, '') FROM users")?;
                let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
                let mut out = Vec::new();
                for r in rows {
                    out.push(r?);
                }
                Ok(out)
            })
            .map_err(AccountError::Internal)?;

        let has_encrypted = users
            .iter()
            .any(|(_, tf)| tf.starts_with(secretcrypt::PREFIX));
        if has_encrypted {
            instancekey::load().map_err(|_| {
                AccountError::Internal("instance key is required to decrypt 2FA secrets".to_string())
            })?;
        } else {
            instancekey::load_or_create().map_err(AccountError::Internal)?;
        }

        for (uuid, tf) in users {
            if tf.is_empty() {
                continue;
            }
            if tf.starts_with(secretcrypt::PREFIX) {
                secretcrypt::decrypt(&tf).map_err(|e| {
                    AccountError::Internal(format!("decrypt stored 2FA secret: {e}"))
                })?;
                continue;
            }
            let encrypted = secretcrypt::encrypt(&tf).map_err(AccountError::Internal)?;
            self.db
                .with_conn(|conn| {
                    conn.execute(
                        "UPDATE users SET two_factor = ?1 WHERE uuid = ?2",
                        params![encrypted, uuid],
                    )?;
                    Ok(())
                })
                .map_err(AccountError::Internal)?;
        }

        let sessions: Vec<String> = self
            .db
            .with_conn(|conn| {
                let mut st = conn.prepare("SELECT session FROM sessions")?;
                let rows = st.query_map([], |r| r.get(0))?;
                let mut out = Vec::new();
                for r in rows {
                    out.push(r?);
                }
                Ok(out)
            })
            .map_err(AccountError::Internal)?;
        for s in sessions {
            if looks_hashed_session(&s) {
                continue;
            }
            let hashed = hash_session_token(&s).map_err(AccountError::Internal)?;
            self.db
                .with_conn(|conn| {
                    conn.execute(
                        "UPDATE sessions SET session = ?1 WHERE session = ?2",
                        params![hashed, s],
                    )?;
                    Ok(())
                })
                .map_err(AccountError::Internal)?;
        }
        Ok(())
    }
}

// --- Pure helpers ---

pub fn hash_legacy_sha256(passwd: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(passwd.as_bytes());
    hasher.update(LEGACY_PASSWORD_SALT.as_bytes());
    STANDARD.encode(hasher.finalize())
}

pub fn verify_argon2id(passwd: &str, encoded: &str) -> bool {
    let parts: Vec<&str> = encoded.split('$').collect();
    if parts.len() != 6 || parts[1] != "argon2id" || !parts[2].starts_with("v=") {
        return false;
    }
    let param_parts: Vec<&str> = parts[3].split(',').collect();
    if param_parts.len() != 3 {
        return false;
    }
    let Ok(m) = param_parts[0]
        .strip_prefix("m=")
        .unwrap_or("")
        .parse::<u32>()
    else {
        return false;
    };
    let Ok(t) = param_parts[1]
        .strip_prefix("t=")
        .unwrap_or("")
        .parse::<u32>()
    else {
        return false;
    };
    let Ok(p) = param_parts[2]
        .strip_prefix("p=")
        .unwrap_or("")
        .parse::<u32>()
    else {
        return false;
    };
    if !(1..=ARGON_MAX_MEMORY).contains(&m)
        || !(1..=ARGON_MAX_TIME).contains(&t)
        || !(1..=ARGON_MAX_THREADS).contains(&p)
    {
        return false;
    }
    let Ok(salt) = STANDARD_NO_PAD.decode(parts[4]) else {
        return false;
    };
    let Ok(expected) = STANDARD_NO_PAD.decode(parts[5]) else {
        return false;
    };
    if salt.is_empty() || expected.is_empty() || expected.len() > ARGON_MAX_KEY_LEN {
        return false;
    }
    let Ok(params) = Params::new(m, t, p, Some(expected.len())) else {
        return false;
    };
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut got = vec![0u8; expected.len()];
    if argon2
        .hash_password_into(passwd.as_bytes(), &salt, &mut got)
        .is_err()
    {
        return false;
    }
    got.as_slice().ct_eq(expected.as_slice()).into()
}

pub fn hash_session_token(plain: &str) -> Result<String, String> {
    let key = instancekey::load_or_create()?;
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key)
        .map_err(|e| format!("hmac init: {e}"))?;
    mac.update(plain.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

pub fn looks_hashed_session(value: &str) -> bool {
    value.len() == 64 && hex::decode(value).is_ok()
}

pub fn session_lookup_key(value: &str) -> String {
    if looks_hashed_session(value) {
        return value.to_string();
    }
    hash_session_token(value).unwrap_or_else(|_| value.to_string())
}

fn session_last_activity(session: &Session) -> Option<DateTime<Utc>> {
    if session.latest_online.timestamp() > 0 && session.latest_online.year() >= 2000 {
        return Some(session.latest_online);
    }
    if session.created_at.timestamp() > 0 && session.created_at.year() >= 2000 {
        return Some(session.created_at);
    }
    None
}

pub fn session_inactive(session: &Session, now: DateTime<Utc>, ttl: Duration) -> bool {
    let ttl = if ttl <= Duration::zero() {
        Duration::seconds(DEFAULT_SESSION_TTL_SECONDS)
    } else {
        ttl
    };
    if session.expires <= now {
        return true;
    }
    if let Some(last) = session_last_activity(session) {
        return last + ttl <= now;
    }
    false
}

pub fn capped_session_expires(
    session: &Session,
    now: DateTime<Utc>,
    ttl: Duration,
) -> DateTime<Utc> {
    let ttl = if ttl <= Duration::zero() {
        Duration::seconds(DEFAULT_SESSION_TTL_SECONDS)
    } else {
        ttl
    };
    let mut next = session.expires;
    let cap_at = now + ttl;
    if next > cap_at {
        next = cap_at;
    }
    if let Some(last) = session_last_activity(session) {
        let idle_cap = last + ttl;
        if next > idle_cap {
            next = idle_cap;
        }
    }
    next
}

pub fn session_for_display(
    mut session: Session,
    now: DateTime<Utc>,
    ttl: Duration,
) -> Session {
    if let Some(last) = session_last_activity(&session) {
        session.latest_online = last;
    }
    session.expires = capped_session_expires(&session, now, ttl);
    session
}

pub fn generate_totp_code_for_counter(secret_base32: &str, counter: i64) -> Option<String> {
    let clean = secret_base32
        .trim()
        .trim_end_matches('=')
        .to_ascii_uppercase();
    let key = BASE32_NOPAD.decode(clean.as_bytes()).ok()?;
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(&key).ok()?;
    mac.update(&(counter as u64).to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let code = ((u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]))
        % 1_000_000;
    Some(format!("{code:06}"))
}

pub fn matching_totp_counter(
    secret_base32: &str,
    code: &str,
    last_accepted: i64,
    unix_secs: i64,
) -> Option<i64> {
    let base = unix_secs / 30;
    for delta in -1..=1 {
        let counter = base + delta;
        if counter <= last_accepted {
            continue;
        }
        let Some(expected) = generate_totp_code_for_counter(secret_base32, counter) else {
            continue;
        };
        if bool::from(expected.as_bytes().ct_eq(code.as_bytes())) {
            return Some(counter);
        }
    }
    None
}

fn row_to_user(r: &rusqlite::Row<'_>) -> Result<User, rusqlite::Error> {
    Ok(User {
        uuid: r.get(0)?,
        username: r.get(1)?,
        passwd: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
        sso_type: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        sso_id: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        two_factor: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
        two_factor_counter: r.get::<_, Option<i64>>(6)?.unwrap_or(0),
        language: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
        color: r.get::<_, Option<String>>(8)?.unwrap_or_default(),
        avatar_version: r.get::<_, Option<String>>(9)?.unwrap_or_default(),
        created_at: parse_db_time(r.get::<_, Option<String>>(10)?),
        updated_at: parse_db_time(r.get::<_, Option<String>>(11)?),
    })
}

fn row_to_session(r: &rusqlite::Row<'_>) -> Result<Session, rusqlite::Error> {
    Ok(Session {
        uuid: r.get::<_, Option<String>>(0)?.unwrap_or_default(),
        session: r.get(1)?,
        user_agent: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
        ip: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        login_method: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        latest_online: parse_db_time(r.get::<_, Option<String>>(5)?),
        latest_user_agent: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
        latest_ip: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
        expires: parse_db_time(r.get::<_, Option<String>>(8)?),
        created_at: parse_db_time(r.get::<_, Option<String>>(9)?),
    })
}
