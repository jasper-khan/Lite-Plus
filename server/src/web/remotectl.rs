use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::database::accounts::{session_lookup_key, AccountError, AccountService};
use crate::utils::random;

pub const SCOPE_REMOTE: &str = "remote";
pub const SCOPE_EXEC: &str = "exec";
pub const GRANT_TTL_SECS: i64 = 10 * 60;
const GRANT_SECRET_SIZE: usize = 32;

const REAUTH_WINDOW: Duration = Duration::from_secs(3 * 60);
const REAUTH_MAX_FAILURES: usize = 5;
const RATE_LIMIT_CAPACITY: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteCtlError {
    GrantRequired,
    GrantInvalid,
    GrantExpired,
    GrantScope,
    GrantPrincipal,
    GrantWorkspace,
    ApiKeyForbidden,
    PasswordRequired,
    PasswordInvalid,
    OtpRequired,
    OtpInvalid,
    SsoReauth,
    RateLimited,
    PasskeyInvalid,
    PasswordBusy,
}

impl RemoteCtlError {
    pub fn is_rate_limited(&self) -> bool {
        matches!(self, Self::RateLimited)
    }

    pub fn is_password_busy(&self) -> bool {
        matches!(self, Self::PasswordBusy)
    }
}

impl std::fmt::Display for RemoteCtlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::GrantRequired => write!(f, "remote grant is required"),
            Self::GrantInvalid => write!(f, "remote grant is invalid"),
            Self::GrantExpired => write!(f, "remote grant has expired"),
            Self::GrantScope => write!(f, "remote grant does not match this page"),
            Self::GrantPrincipal => write!(f, "remote grant does not match this login"),
            Self::GrantWorkspace => write!(f, "remote grant does not match this workspace"),
            Self::ApiKeyForbidden => write!(f, "API keys cannot authorize remote management"),
            Self::PasswordRequired => write!(f, "administrator password is required"),
            Self::PasswordInvalid => write!(f, "administrator password is incorrect"),
            Self::OtpRequired => write!(f, "2FA code is required"),
            Self::OtpInvalid => write!(f, "Invalid 2FA code"),
            Self::SsoReauth => write!(
                f,
                "SSO accounts cannot use remote management until they re-authenticate"
            ),
            Self::RateLimited => write!(f, "too many failed remote authorization attempts"),
            Self::PasskeyInvalid => write!(f, "passkey confirmation failed"),
            Self::PasswordBusy => write!(f, "{}", AccountError::PasswordBusy),
        }
    }
}

#[derive(Clone)]
struct StoredGrant {
    hash: [u8; 32],
    user_uuid: String,
    login_session: String,
    scope: String,
    page_id: String,
    expires_at: DateTime<Utc>,
    epoch: u64,
}

#[derive(Clone)]
struct ExecPermit {
    user_uuid: String,
    login_session: String,
    expires_at: DateTime<Utc>,
    epoch: u64,
}

struct PreparedGrant {
    plain: String,
    sum: [u8; 32],
    user_uuid: String,
    login_session: String,
    scope: String,
    page_id: String,
    expires_at: DateTime<Utc>,
    epoch: u64,
}

#[derive(Default)]
struct GrantState {
    grants: HashMap<String, StoredGrant>,
    exec_permits: HashMap<String, ExecPermit>,
}

#[derive(Clone, Copy)]
struct RateBucket {
    window_start: Instant,
    failures: usize,
}

#[derive(Default)]
struct RateState {
    by_user: HashMap<String, RateBucket>,
    by_ip: HashMap<String, RateBucket>,
    by_pair: HashMap<String, RateBucket>,
}

#[derive(Default, Clone)]
pub struct RemoteCtlHooks {
    pub close_login_sessions: Option<Arc<dyn Fn(&str) + Send + Sync>>,
    pub close_user_sessions: Option<Arc<dyn Fn(&str) + Send + Sync>>,
    pub close_all_sessions: Option<Arc<dyn Fn() + Send + Sync>>,
    pub after_revoke_login: Option<Arc<dyn Fn(&str) + Send + Sync>>,
    pub after_revoke_all: Option<Arc<dyn Fn() + Send + Sync>>,
}

pub struct RemoteCtlService {
    accounts: Arc<AccountService>,
    grants: Mutex<GrantState>,
    rates: Mutex<RateState>,
    hooks: RwLock<RemoteCtlHooks>,
}

impl RemoteCtlService {
    pub fn new(accounts: Arc<AccountService>) -> Self {
        Self {
            accounts,
            grants: Mutex::new(GrantState::default()),
            rates: Mutex::new(RateState::default()),
            hooks: RwLock::new(RemoteCtlHooks::default()),
        }
    }

    pub fn set_hooks(&self, hooks: RemoteCtlHooks) {
        *self.hooks.write().unwrap() = hooks;
    }

    pub fn set_close_session_hooks(
        &self,
        close_login: Arc<dyn Fn(&str) + Send + Sync>,
        close_user: Arc<dyn Fn(&str) + Send + Sync>,
        close_all: Arc<dyn Fn() + Send + Sync>,
    ) {
        let mut h = self.hooks.write().unwrap();
        h.close_login_sessions = Some(close_login);
        h.close_user_sessions = Some(close_user);
        h.close_all_sessions = Some(close_all);
    }

    pub fn set_revoke_listeners(
        &self,
        after_login: Arc<dyn Fn(&str) + Send + Sync>,
        after_all: Arc<dyn Fn() + Send + Sync>,
    ) {
        let mut h = self.hooks.write().unwrap();
        h.after_revoke_login = Some(after_login);
        h.after_revoke_all = Some(after_all);
    }

    pub fn issue_grant(
        &self,
        user_uuid: &str,
        login_session: &str,
        scope: &str,
        page_id: &str,
    ) -> Result<(String, DateTime<Utc>), RemoteCtlError> {
        let epoch = self.accounts.user_security_epoch(user_uuid);
        self.issue_grant_at_epoch(user_uuid, login_session, scope, page_id, epoch)
    }

    pub fn issue_grant_at_epoch(
        &self,
        user_uuid: &str,
        login_session: &str,
        scope: &str,
        page_id: &str,
        epoch: u64,
    ) -> Result<(String, DateTime<Utc>), RemoteCtlError> {
        self.issue_grant_until(
            user_uuid,
            login_session,
            scope,
            page_id,
            Utc::now() + ChronoDuration::seconds(GRANT_TTL_SECS),
            epoch,
        )
    }

    fn issue_grant_until(
        &self,
        user_uuid: &str,
        login_session: &str,
        scope: &str,
        page_id: &str,
        expires: DateTime<Utc>,
        epoch: u64,
    ) -> Result<(String, DateTime<Utc>), RemoteCtlError> {
        let mut prepared = prepare_grant(user_uuid, login_session, scope, page_id, expires)?;
        let mut st = self.grants.lock().unwrap();
        if self.accounts.user_security_epoch(&prepared.user_uuid) != epoch {
            return Err(RemoteCtlError::GrantInvalid);
        }
        prepared.epoch = epoch;
        Ok(store_grant_locked(&mut st, prepared))
    }

    pub fn consume_and_rotate_grant(
        &self,
        plain: &str,
        user_uuid: &str,
        login_session: &str,
        scope: &str,
        page_id: &str,
    ) -> Result<(String, DateTime<Utc>), RemoteCtlError> {
        let stored = self.lookup_grant(plain, user_uuid, login_session, scope, page_id, true)?;
        self.issue_grant_until(
            &stored.user_uuid,
            &stored.login_session,
            &stored.scope,
            &stored.page_id,
            stored.expires_at,
            stored.epoch,
        )
    }

    pub fn take_exec_grant(
        &self,
        plain: &str,
        user_uuid: &str,
        login_session: &str,
        page_id: &str,
    ) -> Result<(DateTime<Utc>, u64), RemoteCtlError> {
        let stored =
            self.lookup_grant(plain, user_uuid, login_session, SCOPE_EXEC, page_id, true)?;
        Ok((stored.expires_at, stored.epoch))
    }

    pub fn rotate_exec_grant(
        &self,
        user_uuid: &str,
        login_session: &str,
        page_id: &str,
        expires: DateTime<Utc>,
        epoch: u64,
    ) -> Result<(String, DateTime<Utc>), RemoteCtlError> {
        let mut prepared = prepare_grant(user_uuid, login_session, SCOPE_EXEC, page_id, expires)?;
        let mut st = self.grants.lock().unwrap();
        let key = exec_permit_key(
            &prepared.user_uuid,
            &prepared.login_session,
            &prepared.page_id,
        );
        let permit = st.exec_permits.remove(&key);
        let Some(permit) = permit else {
            return Err(RemoteCtlError::GrantInvalid);
        };
        if permit.epoch != epoch || self.accounts.user_security_epoch(&prepared.user_uuid) != permit.epoch
        {
            return Err(RemoteCtlError::GrantInvalid);
        }
        prepared.expires_at = permit.expires_at;
        prepared.epoch = permit.epoch;
        Ok(store_grant_locked(&mut st, prepared))
    }

    fn lookup_grant(
        &self,
        plain: &str,
        user_uuid: &str,
        login_session: &str,
        scope: &str,
        page_id: &str,
        consume: bool,
    ) -> Result<StoredGrant, RemoteCtlError> {
        if plain.is_empty() {
            return Err(RemoteCtlError::GrantRequired);
        }
        let sum = sha256_bytes(plain.as_bytes());
        let key = hex::encode(sum);
        let now = Utc::now();
        let mut st = self.grants.lock().unwrap();
        prune_grants_locked(&mut st, now);
        let Some(stored) = st.grants.get(&key).cloned() else {
            return Err(RemoteCtlError::GrantInvalid);
        };
        if !bool::from(stored.hash.ct_eq(&sum)) {
            return Err(RemoteCtlError::GrantInvalid);
        }
        if stored.user_uuid != user_uuid || stored.login_session != session_lookup_key(login_session)
        {
            return Err(RemoteCtlError::GrantPrincipal);
        }
        if stored.scope != scope {
            return Err(RemoteCtlError::GrantScope);
        }
        if stored.page_id != page_id.trim() {
            return Err(RemoteCtlError::GrantWorkspace);
        }
        if stored.expires_at <= now {
            st.grants.remove(&key);
            return Err(RemoteCtlError::GrantExpired);
        }
        if self.accounts.user_security_epoch(&stored.user_uuid) != stored.epoch {
            st.grants.remove(&key);
            return Err(RemoteCtlError::GrantInvalid);
        }
        if consume {
            st.grants.remove(&key);
            if stored.scope == SCOPE_EXEC {
                let pkey = exec_permit_key(
                    &stored.user_uuid,
                    &stored.login_session,
                    &stored.page_id,
                );
                st.exec_permits.insert(
                    pkey,
                    ExecPermit {
                        user_uuid: stored.user_uuid.clone(),
                        login_session: stored.login_session.clone(),
                        expires_at: stored.expires_at,
                        epoch: stored.epoch,
                    },
                );
            }
        }
        Ok(stored)
    }

    pub fn revoke_grant(&self, plain: &str) {
        if plain.is_empty() {
            return;
        }
        let key = hex::encode(sha256_bytes(plain.as_bytes()));
        self.grants.lock().unwrap().grants.remove(&key);
    }

    pub fn revoke_login(&self, login_session: &str) {
        if login_session.is_empty() {
            return;
        }
        let hashed = session_lookup_key(login_session);
        {
            let mut st = self.grants.lock().unwrap();
            st.grants.retain(|_, g| g.login_session != hashed);
            st.exec_permits.retain(|_, p| p.login_session != hashed);
        }
        let hooks = self.hooks.read().unwrap().clone();
        if let Some(cb) = hooks.close_login_sessions {
            cb(&hashed);
        }
        if let Some(cb) = hooks.after_revoke_login {
            cb(&hashed);
        }
    }

    pub fn revoke_user(&self, user_uuid: &str) {
        if user_uuid.is_empty() {
            return;
        }
        {
            let mut st = self.grants.lock().unwrap();
            st.grants.retain(|_, g| g.user_uuid != user_uuid);
            st.exec_permits.retain(|_, p| p.user_uuid != user_uuid);
        }
        let hooks = self.hooks.read().unwrap().clone();
        if let Some(cb) = hooks.close_user_sessions {
            cb(user_uuid);
        }
    }

    pub fn revoke_all(&self) {
        {
            let mut st = self.grants.lock().unwrap();
            st.grants.clear();
            st.exec_permits.clear();
        }
        let hooks = self.hooks.read().unwrap().clone();
        if let Some(cb) = hooks.close_all_sessions {
            cb();
        }
        if let Some(cb) = hooks.after_revoke_all {
            cb();
        }
    }

    // ---- Reauthentication & Rate Limiting ----

    pub fn reauthorize(
        &self,
        user_uuid: &str,
        password: &str,
        otp: &str,
        client_ip: &str,
    ) -> Result<(), RemoteCtlError> {
        if user_uuid.is_empty() {
            return Err(RemoteCtlError::GrantPrincipal);
        }
        if self.throttled(user_uuid, client_ip) {
            return Err(RemoteCtlError::RateLimited);
        }
        let user = match self.accounts.get_user_by_uuid(user_uuid) {
            Ok(u) => u,
            Err(_) => {
                self.record_failure(user_uuid, client_ip);
                return Err(RemoteCtlError::GrantPrincipal);
            }
        };
        if !user.two_factor.is_empty() {
            if otp.is_empty() {
                self.record_failure(user_uuid, client_ip);
                return Err(RemoteCtlError::OtpRequired);
            }
            match self.accounts.verify_2fa(user_uuid, otp) {
                Ok(true) => {
                    self.clear_pair_failures(user_uuid, client_ip);
                    return Ok(());
                }
                _ => {
                    self.record_failure(user_uuid, client_ip);
                    return Err(RemoteCtlError::OtpInvalid);
                }
            }
        }
        if password.is_empty() {
            return Err(RemoteCtlError::PasswordRequired);
        }
        match self.accounts.verify_password_for_uuid(user_uuid, password) {
            Ok(()) => {
                self.clear_pair_failures(user_uuid, client_ip);
                Ok(())
            }
            Err(AccountError::PasswordBusy) => Err(RemoteCtlError::PasswordBusy),
            Err(_) => {
                self.record_failure(user_uuid, client_ip);
                Err(RemoteCtlError::PasswordInvalid)
            }
        }
    }

    pub fn reauthorize_passkey<F>(
        &self,
        user_uuid: &str,
        client_ip: &str,
        verify: F,
    ) -> Result<(), RemoteCtlError>
    where
        F: FnOnce() -> Result<(), String>,
    {
        if user_uuid.is_empty() {
            return Err(RemoteCtlError::GrantPrincipal);
        }
        if self.throttled(user_uuid, client_ip) {
            return Err(RemoteCtlError::RateLimited);
        }
        if let Err(err) = verify() {
            if err == AccountError::PasswordBusy.to_string() {
                return Err(RemoteCtlError::PasswordBusy);
            }
            self.record_failure(user_uuid, client_ip);
            return Err(RemoteCtlError::PasskeyInvalid);
        }
        self.clear_pair_failures(user_uuid, client_ip);
        Ok(())
    }

    fn throttled(&self, user_uuid: &str, client_ip: &str) -> bool {
        let mut st = self.rates.lock().unwrap();
        let now = Instant::now();
        prune_rate_limits_locked(&mut st, now);
        bucket_throttled(st.by_user.get(user_uuid), now)
            || bucket_throttled(st.by_ip.get(client_ip), now)
            || bucket_throttled(st.by_pair.get(&rate_key(user_uuid, client_ip)), now)
    }

    fn record_failure(&self, user_uuid: &str, client_ip: &str) {
        let mut st = self.rates.lock().unwrap();
        let now = Instant::now();
        prune_rate_limits_locked(&mut st, now);
        bump_map(&mut st.by_user, user_uuid.to_string(), now);
        bump_map(&mut st.by_ip, client_ip.to_string(), now);
        bump_map(&mut st.by_pair, rate_key(user_uuid, client_ip), now);
        evict_oldest_locked(&mut st.by_user);
        evict_oldest_locked(&mut st.by_ip);
        evict_oldest_locked(&mut st.by_pair);
    }

    fn clear_pair_failures(&self, user_uuid: &str, client_ip: &str) {
        let mut st = self.rates.lock().unwrap();
        st.by_pair.remove(&rate_key(user_uuid, client_ip));
    }
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn exec_permit_key(user_uuid: &str, login_session: &str, page_id: &str) -> String {
    format!("{user_uuid}\x00{login_session}\x00{page_id}")
}

fn prepare_grant(
    user_uuid: &str,
    login_session: &str,
    scope: &str,
    page_id: &str,
    expires: DateTime<Utc>,
) -> Result<PreparedGrant, RemoteCtlError> {
    if user_uuid.is_empty() || login_session.is_empty() {
        return Err(RemoteCtlError::GrantPrincipal);
    }
    let hashed_login = session_lookup_key(login_session);
    if scope != SCOPE_REMOTE && scope != SCOPE_EXEC {
        return Err(RemoteCtlError::GrantScope);
    }
    let page = page_id.trim();
    if page.is_empty() {
        return Err(RemoteCtlError::GrantWorkspace);
    }
    if expires <= Utc::now() {
        return Err(RemoteCtlError::GrantExpired);
    }
    let plain = hex::encode(random::random_bytes(GRANT_SECRET_SIZE));
    let sum = sha256_bytes(plain.as_bytes());
    Ok(PreparedGrant {
        plain,
        sum,
        user_uuid: user_uuid.to_string(),
        login_session: hashed_login,
        scope: scope.to_string(),
        page_id: page.to_string(),
        expires_at: expires,
        epoch: 0,
    })
}

fn store_grant_locked(st: &mut GrantState, prepared: PreparedGrant) -> (String, DateTime<Utc>) {
    prune_grants_locked(st, Utc::now());
    let key = hex::encode(prepared.sum);
    let expires = prepared.expires_at;
    let plain = prepared.plain;
    st.grants.insert(
        key,
        StoredGrant {
            hash: prepared.sum,
            user_uuid: prepared.user_uuid,
            login_session: prepared.login_session,
            scope: prepared.scope,
            page_id: prepared.page_id,
            expires_at: expires,
            epoch: prepared.epoch,
        },
    );
    (plain, expires)
}

fn prune_grants_locked(st: &mut GrantState, now: DateTime<Utc>) {
    st.grants.retain(|_, g| g.expires_at > now);
}

fn rate_key(user_uuid: &str, client_ip: &str) -> String {
    format!("{user_uuid}|{client_ip}")
}

fn bucket_throttled(bucket: Option<&RateBucket>, now: Instant) -> bool {
    let Some(b) = bucket else {
        return false;
    };
    if now.duration_since(b.window_start) > REAUTH_WINDOW {
        return false;
    }
    b.failures >= REAUTH_MAX_FAILURES
}

fn bump_map(buckets: &mut HashMap<String, RateBucket>, key: String, now: Instant) {
    match buckets.get_mut(&key) {
        Some(b) if now.duration_since(b.window_start) <= REAUTH_WINDOW => {
            b.failures += 1;
        }
        _ => {
            buckets.insert(
                key,
                RateBucket {
                    window_start: now,
                    failures: 1,
                },
            );
        }
    }
}

fn prune_rate_limits_locked(st: &mut RateState, now: Instant) {
    st.by_user
        .retain(|_, b| now.duration_since(b.window_start) <= REAUTH_WINDOW);
    st.by_ip
        .retain(|_, b| now.duration_since(b.window_start) <= REAUTH_WINDOW);
    st.by_pair
        .retain(|_, b| now.duration_since(b.window_start) <= REAUTH_WINDOW);
}

fn evict_oldest_locked(buckets: &mut HashMap<String, RateBucket>) {
    while buckets.len() > RATE_LIMIT_CAPACITY {
        if let Some(oldest) = buckets
            .iter()
            .min_by_key(|(_, b)| b.window_start)
            .map(|(k, _)| k.clone())
        {
            buckets.remove(&oldest);
        } else {
            break;
        }
    }
}
