pub mod chain;
pub mod route;
pub mod snapshot;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use argon2::password_hash::SaltString;
use argon2::{Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rand::rngs::OsRng;
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::database::dbcore::{format_db_time, parse_db_time, parse_db_time_opt, DbCore};
use crate::nodemgt::inboundcfg;
use crate::nodemgt::models::*;
use crate::utils::{secretcrypt, trafficreset};

pub const LEDGER_REASON_USAGE: &str = "usage";
pub const LEDGER_REASON_USAGE_DEDUP: &str = "usage_dedup";
const USAGE_DEDUP_RETENTION_HOURS: i64 = 24;
const FINISHED_COMMAND_RETENTION_DAYS: i64 = 7;
const RETENTION_CLEANUP_BATCH: i64 = 5000;
pub(crate) const SQLITE_CHUNK_SIZE: usize = 500;
const PRESENCE_FRESH_SECS: i64 = 45;

pub const DIAL_STACK_DUAL: &str = "dual";
pub const DIAL_STACK_IPV4: &str = "ipv4";
pub const DIAL_STACK_IPV6: &str = "ipv6";
pub const DIAL_STACK_PREFER_IPV4: &str = "prefer_ipv4";
pub const DIAL_STACK_PREFER_IPV6: &str = "prefer_ipv6";

#[derive(Debug, Clone)]
pub enum StoreError {
    NotFound(String),
    Conflict(String),
    Invalid(String),
    Quota(String),
    UserDisabled(String),
    UserExpired(String),
    Forbidden(String),
    Internal(String),
}

impl StoreError {
    pub fn not_found() -> Self {
        Self::NotFound("nodemgt: not found".to_string())
    }
    pub fn conflict(msg: impl Into<String>) -> Self {
        let m = msg.into();
        if m.is_empty() {
            Self::Conflict("nodemgt: conflict".to_string())
        } else {
            Self::Conflict(format!("nodemgt: conflict: {m}"))
        }
    }
    pub fn invalid(msg: impl Into<String>) -> Self {
        let m = msg.into();
        if m.is_empty() {
            Self::Invalid("nodemgt: invalid".to_string())
        } else {
            Self::Invalid(format!("nodemgt: invalid: {m}"))
        }
    }
    pub fn forbidden(msg: impl Into<String>) -> Self {
        let m = msg.into();
        if m.is_empty() {
            Self::Forbidden("nodemgt: node mismatch".to_string())
        } else {
            Self::Forbidden(format!("nodemgt: node mismatch: {m}"))
        }
    }
    pub fn user_disabled() -> Self {
        Self::UserDisabled("nodemgt: user disabled".to_string())
    }
    pub fn user_expired() -> Self {
        Self::UserExpired("nodemgt: user expired".to_string())
    }
    pub fn internal(msg: impl Into<String>) -> Self {
        Self::Internal(msg.into())
    }
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound(_))
    }
    pub fn is_conflict(&self) -> bool {
        matches!(self, Self::Conflict(_))
    }
    pub fn is_forbidden(&self) -> bool {
        matches!(self, Self::Forbidden(_))
    }
    pub fn is_invalid_param(&self) -> bool {
        matches!(
            self,
            Self::NotFound(_)
                | Self::Conflict(_)
                | Self::Invalid(_)
                | Self::Quota(_)
                | Self::UserDisabled(_)
                | Self::UserExpired(_)
        )
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(s)
            | Self::Conflict(s)
            | Self::Invalid(s)
            | Self::Quota(s)
            | Self::UserDisabled(s)
            | Self::UserExpired(s)
            | Self::Forbidden(s)
            | Self::Internal(s) => f.write_str(s),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        if matches!(e, rusqlite::Error::QueryReturnedNoRows) {
            return Self::not_found();
        }
        Self::Internal(e.to_string())
    }
}

pub type StoreResult<T> = Result<T, StoreError>;

pub struct NodeMgtStore {
    pub db: Arc<DbCore>,
    on_sub_setting_change: std::sync::RwLock<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl NodeMgtStore {
    pub fn new(db: Arc<DbCore>) -> Self {
        Self {
            db,
            on_sub_setting_change: std::sync::RwLock::new(None),
        }
    }

    pub fn set_on_sub_setting_change(&self, cb: Arc<dyn Fn() + Send + Sync>) {
        if let Ok(mut guard) = self.on_sub_setting_change.write() {
            *guard = Some(cb);
        }
    }

    fn notify_sub_setting_change(&self, key: &str) {
        if key.trim().starts_with("sub_") {
            if let Ok(guard) = self.on_sub_setting_change.read() {
                if let Some(ref cb) = *guard {
                    cb();
                }
            }
        }
    }

    pub fn with_conn<T, F>(&self, f: F) -> StoreResult<T>
    where
        F: FnOnce(&Connection) -> StoreResult<T>,
    {
        let mut out: Option<StoreResult<T>> = None;
        self.db
            .with_conn(|conn| {
                out = Some(f(conn));
                Ok(())
            })
            .map_err(StoreError::Internal)?;
        out.unwrap()
    }

    pub fn with_tx<T, F>(&self, f: F) -> StoreResult<T>
    where
        F: FnOnce(&Connection) -> StoreResult<T>,
    {
        let mut out: Option<StoreResult<T>> = None;
        self.db
            .with_conn_mut(|conn| {
                let tx = conn.transaction()?;
                let res = f(&tx);
                match res {
                    Ok(v) => {
                        tx.commit()?;
                        out = Some(Ok(v));
                    }
                    Err(e) => {
                        let _ = tx.rollback();
                        out = Some(Err(e));
                    }
                }
                Ok(())
            })
            .map_err(StoreError::Internal)?;
        out.unwrap()
    }

    // Startup maintenance (1:1 store.Migrate non-legacy checks)
    pub fn startup_housekeeping(&self) -> StoreResult<()> {
        self.with_tx(|conn| {
            backfill_cert_auto_renew_conn(conn)?;
            prune_orphan_grants_conn(conn)?;
            migrate_audit_events_to_logs_conn(conn)?;
            purge_missing_nodes_conn(conn)
        })
    }

    // ---- Inbounds ----
    pub fn list_inbounds(&self, node_uuid: &str) -> StoreResult<Vec<Inbound>> {
        self.with_conn(|conn| list_inbounds_conn(conn, node_uuid))
    }

    pub fn next_inbound_sort_index(&self, node_uuid: &str) -> i32 {
        self.with_conn(|conn| Ok(next_inbound_sort_index_conn(conn, node_uuid)))
            .unwrap_or(1)
    }

    pub fn reorder_inbounds(&self, node_uuid: &str, ids: &[String]) -> StoreResult<()> {
        self.with_tx(|conn| reorder_inbounds_conn(conn, node_uuid, ids))
    }

    pub fn get_inbound(&self, id: &str) -> StoreResult<Inbound> {
        self.with_conn(|conn| get_inbound_conn(conn, id))
    }

    pub fn upsert_inbound(&self, row: &mut Inbound) -> StoreResult<()> {
        self.with_tx(|conn| upsert_inbound_conn(conn, row))
    }

    pub fn delete_inbound(&self, id: &str) -> StoreResult<()> {
        self.with_tx(|conn| delete_inbound_conn(conn, id))
    }

    // ---- Outbounds ----
    pub fn list_outbounds(&self, node_uuid: &str) -> StoreResult<Vec<Outbound>> {
        self.with_conn(|conn| list_outbounds_conn(conn, node_uuid))
    }

    pub fn get_outbound(&self, id: &str) -> StoreResult<Outbound> {
        self.with_conn(|conn| get_outbound_conn(conn, id))
    }

    pub fn upsert_outbound(&self, row: &mut Outbound) -> StoreResult<()> {
        self.with_tx(|conn| upsert_outbound_conn(conn, row))
    }

    pub fn delete_outbound(&self, id: &str) -> StoreResult<()> {
        self.with_tx(|conn| delete_outbound_conn(conn, id))
    }

    pub fn resolve_probe_core(&self, out: &Outbound) -> String {
        self.with_conn(|conn| Ok(resolve_probe_core_conn(conn, out)))
            .unwrap_or_else(|_| out.core.clone())
    }

    // ---- Routes ----
    pub fn list_routes(&self, node_uuid: &str) -> StoreResult<Vec<Route>> {
        self.with_conn(|conn| list_routes_conn(conn, node_uuid))
    }

    pub fn get_route(&self, id: &str) -> StoreResult<Route> {
        self.with_conn(|conn| get_route_conn(conn, id))
    }

    pub fn upsert_route(&self, row: &mut Route) -> StoreResult<()> {
        self.with_tx(|conn| upsert_route_conn(conn, row))
    }

    pub fn upsert_user_route(&self, row: &mut Route) -> StoreResult<()> {
        self.with_tx(|conn| route::upsert_user_route_conn(conn, row))
    }

    pub fn delete_route(&self, id: &str) -> StoreResult<()> {
        self.with_tx(|conn| delete_route_conn(conn, id))
    }

    // ---- Chains ----
    pub fn list_chain_views(&self, node_uuid: &str) -> StoreResult<Vec<chain::ChainView>> {
        self.with_conn(|conn| chain::list_chain_views_conn(conn, node_uuid))
    }

    pub fn get_chain_view(&self, id: &str) -> StoreResult<chain::ChainView> {
        self.with_conn(|conn| chain::get_chain_view_conn(conn, id))
    }

    pub fn upsert_chain(&self, input: chain::ChainUpsert) -> StoreResult<(chain::ChainView, Vec<String>)> {
        self.with_tx(|conn| chain::upsert_chain_conn(conn, input))
    }

    pub fn delete_chain(&self, id: &str) -> StoreResult<Vec<String>> {
        self.with_tx(|conn| chain::delete_chain_conn(conn, id))
    }

    pub fn detach_inbound_chains(&self, inbound_id: &str) -> StoreResult<Vec<String>> {
        self.with_tx(|conn| chain::detach_inbound_chains_conn(conn, inbound_id))
    }

    pub fn sync_chains_for_landing(&self, inbound_id: &str) -> StoreResult<Vec<String>> {
        self.with_tx(|conn| chain::sync_chains_for_landing_conn(conn, inbound_id))
    }

    pub fn inbound_bound_to_chain(&self, id: &str) -> bool {
        self.with_conn(|conn| Ok(chain::inbound_bound_to_chain_conn(conn, id)))
            .unwrap_or(false)
    }

    // ---- Users & Grants & Presence ----
    pub fn list_users(&self, node_uuid: &str) -> StoreResult<Vec<NodeUser>> {
        self.with_conn(|conn| list_users_conn(conn, node_uuid))
    }

    pub fn get_user(&self, id: &str) -> StoreResult<NodeUser> {
        self.with_conn(|conn| get_user_conn(conn, id))
    }

    pub fn upsert_user(&self, row: &mut NodeUser) -> StoreResult<()> {
        self.with_tx(|conn| upsert_user_conn(conn, row))
    }

    pub fn save_user_profile(&self, row: &mut NodeUser) -> StoreResult<()> {
        self.with_tx(|conn| save_user_profile_conn(conn, row))
    }

    pub fn set_user_expiry_and_reset(
        &self,
        id: &str,
        expires: Option<DateTime<Utc>>,
        reset_day: i32,
        at: DateTime<Utc>,
    ) -> StoreResult<()> {
        self.with_tx(|conn| set_user_expiry_and_reset_conn(conn, id, expires, reset_day, at))
    }

    pub fn list_monthly_reset_users(&self) -> StoreResult<Vec<NodeUser>> {
        self.with_conn(list_monthly_reset_users_conn)
    }

    pub fn delete_user(&self, id: &str) -> StoreResult<()> {
        self.with_tx(|conn| delete_user_conn(conn, id))
    }

    pub fn set_user_status(&self, id: &str, status: &str) -> StoreResult<()> {
        self.with_tx(|conn| set_user_status_conn(conn, id, status))
    }

    pub fn replace_grants(&self, user_id: &str, inbound_ids: &[String]) -> StoreResult<()> {
        self.with_tx(|conn| replace_grants_conn(conn, user_id, inbound_ids))
    }

    pub fn list_grants(&self, user_id: &str) -> StoreResult<Vec<Grant>> {
        self.with_conn(|conn| list_grants_conn(conn, user_id))
    }

    pub fn list_user_views(&self, node_uuid: &str) -> StoreResult<Vec<UserView>> {
        self.with_conn(|conn| list_user_views_conn(conn, node_uuid))
    }

    pub fn get_user_view(&self, id: &str) -> StoreResult<UserView> {
        self.with_conn(|conn| get_user_view_conn(conn, id))
    }

    pub fn record_user_presence(
        &self,
        node_uuid: &str,
        user_id: &str,
        online: bool,
        ips: &[UserIPView],
    ) -> StoreResult<()> {
        self.with_tx(|conn| record_user_presence_conn(conn, node_uuid, user_id, online, ips))
    }

    pub fn clear_user_ips(&self, user_id: &str) -> StoreResult<()> {
        self.with_tx(|conn| clear_user_ips_conn(conn, user_id))
    }

    // ---- Extra Links ----
    pub fn list_user_extra_links(&self, user_id: &str) -> StoreResult<Vec<UserExtraLink>> {
        self.with_conn(|conn| list_user_extra_links_conn(conn, user_id))
    }

    pub fn replace_user_extra_links(
        &self,
        user_id: &str,
        rows: &[UserExtraLink],
    ) -> StoreResult<()> {
        self.with_tx(|conn| replace_user_extra_links_conn(conn, user_id, rows))
    }

    pub fn record_user_extra_link_fetch(
        &self,
        id: &str,
        err_msg: &str,
        at: DateTime<Utc>,
    ) -> StoreResult<()> {
        self.with_tx(|conn| record_user_extra_link_fetch_conn(conn, id, err_msg, at))
    }

    // ---- Credentials ----
    pub fn issue_credential(
        &self,
        user_id: &str,
        kind: &str,
        plain: &str,
        expires: Option<DateTime<Utc>>,
    ) -> StoreResult<(Credential, String)> {
        self.with_tx(|conn| issue_credential_conn(conn, user_id, kind, plain, expires))
    }

    pub fn rotate_credential(&self, id: &str) -> StoreResult<(Credential, String)> {
        self.with_tx(|conn| rotate_credential_conn(conn, id))
    }

    pub fn revoke_credential(&self, id: &str) -> StoreResult<()> {
        self.with_tx(|conn| revoke_credential_conn(conn, id))
    }

    pub fn list_credentials(&self, user_id: &str) -> StoreResult<Vec<Credential>> {
        self.with_conn(|conn| list_credentials_conn(conn, user_id))
    }

    pub fn get_credential(&self, id: &str) -> StoreResult<Credential> {
        self.with_conn(|conn| get_credential_conn(conn, id))
    }

    // ---- Plans & Assignments ----
    pub fn list_plans(&self) -> StoreResult<Vec<Plan>> {
        self.with_conn(list_plans_conn)
    }

    pub fn get_plan(&self, id: &str) -> StoreResult<Plan> {
        self.with_conn(|conn| get_plan_conn(conn, id))
    }

    pub fn upsert_plan(&self, row: &mut Plan) -> StoreResult<()> {
        self.with_tx(|conn| upsert_plan_conn(conn, row))
    }

    pub fn delete_plan(&self, id: &str) -> StoreResult<()> {
        self.with_tx(|conn| delete_plan_conn(conn, id))
    }

    pub fn find_assignment_by_op(&self, op_id: &str) -> StoreResult<Assignment> {
        self.with_conn(|conn| find_assignment_by_op_conn(conn, op_id))
    }

    pub fn list_assignments(&self, user_id: &str) -> StoreResult<Vec<Assignment>> {
        self.with_conn(|conn| list_assignments_conn(conn, user_id))
    }

    // ---- Subscriptions & Templates ----
    pub fn hide_relay_subscriptions(&self) -> StoreResult<()> {
        self.with_tx(hide_relay_subscriptions_conn)
    }

    pub fn list_subscriptions(&self) -> StoreResult<Vec<Subscription>> {
        self.with_conn(list_subscriptions_conn)
    }

    pub fn get_subscription(&self, id: &str) -> StoreResult<Subscription> {
        self.with_conn(|conn| get_subscription_conn(conn, id))
    }

    pub fn get_subscription_by_user(&self, user_id: &str) -> StoreResult<Subscription> {
        self.with_conn(|conn| get_subscription_by_user_conn(conn, user_id))
    }

    pub fn ensure_subscription(&self, user_id: &str) -> StoreResult<Subscription> {
        self.with_tx(|conn| ensure_subscription_conn(conn, user_id))
    }

    pub fn get_subscription_by_token(&self, token: &str) -> StoreResult<Subscription> {
        self.with_tx(|conn| get_subscription_by_token_conn(conn, token))
    }

    pub fn upsert_subscription(&self, row: &mut Subscription) -> StoreResult<()> {
        self.with_tx(|conn| upsert_subscription_conn(conn, row))
    }

    pub fn delete_subscription(&self, id: &str) -> StoreResult<()> {
        self.with_tx(|conn| delete_subscription_conn(conn, id))
    }

    pub fn list_subscription_templates(&self) -> StoreResult<Vec<SubscriptionTemplate>> {
        self.with_conn(list_subscription_templates_conn)
    }

    pub fn get_subscription_template(&self, id: &str) -> StoreResult<SubscriptionTemplate> {
        self.with_conn(|conn| get_subscription_template_conn(conn, id))
    }

    pub fn upsert_subscription_template(&self, row: &mut SubscriptionTemplate) -> StoreResult<()> {
        self.with_tx(|conn| upsert_subscription_template_conn(conn, row))
    }

    pub fn delete_subscription_template(&self, id: &str) -> StoreResult<()> {
        self.with_tx(|conn| delete_subscription_template_conn(conn, id))
    }

    pub fn list_subscription_template_bindings(
        &self,
    ) -> StoreResult<Vec<SubscriptionTemplateBinding>> {
        self.with_conn(list_subscription_template_bindings_conn)
    }

    pub fn set_subscription_template_binding(
        &self,
        row: &mut SubscriptionTemplateBinding,
    ) -> StoreResult<()> {
        self.with_tx(|conn| set_subscription_template_binding_conn(conn, row))
    }

    pub fn resolve_subscription_template(
        &self,
        row: &Subscription,
        client: &str,
    ) -> StoreResult<Option<SubscriptionTemplate>> {
        self.with_conn(|conn| resolve_subscription_template_conn(conn, row, client))
    }

    // ---- Certs & Root Certs ----
    pub fn list_root_certs(&self) -> StoreResult<Vec<RootCertificate>> {
        self.with_conn(list_root_certs_conn)
    }

    pub fn get_root_cert(&self, id: &str) -> StoreResult<RootCertificate> {
        self.with_conn(|conn| get_root_cert_conn(conn, id))
    }

    pub fn get_root_cert_by_domain(&self, domain: &str) -> StoreResult<RootCertificate> {
        self.with_conn(|conn| get_root_cert_by_domain_conn(conn, domain))
    }

    pub fn upsert_root_cert(&self, row: &mut RootCertificate) -> StoreResult<()> {
        self.with_tx(|conn| upsert_root_cert_conn(conn, row))
    }

    pub fn delete_root_cert(&self, id: &str) -> StoreResult<()> {
        self.with_tx(|conn| delete_root_cert_conn(conn, id))
    }

    pub fn list_certs_by_root(&self, root_id: &str) -> StoreResult<Vec<Certificate>> {
        self.with_conn(|conn| list_certs_by_root_conn(conn, root_id))
    }

    pub fn list_certs(&self, node_uuid: &str) -> StoreResult<Vec<Certificate>> {
        self.with_conn(|conn| list_certs_conn(conn, node_uuid))
    }

    pub fn get_cert(&self, id: &str) -> StoreResult<Certificate> {
        self.with_conn(|conn| get_cert_conn(conn, id))
    }

    pub fn upsert_cert(&self, row: &mut Certificate) -> StoreResult<()> {
        self.with_tx(|conn| upsert_cert_conn(conn, row))
    }

    pub fn delete_cert(&self, id: &str) -> StoreResult<()> {
        self.with_tx(|conn| delete_cert_conn(conn, id))
    }

    // ---- Control Commands ----
    pub fn enqueue_command(&self, cmd: &mut ControlCommand) -> StoreResult<()> {
        self.with_tx(|conn| enqueue_command_conn(conn, cmd))
    }

    pub fn pending_commands(&self, node_uuid: &str) -> StoreResult<Vec<ControlCommand>> {
        self.with_conn(|conn| pending_commands_conn(conn, node_uuid))
    }

    pub fn due_commands(
        &self,
        node_uuid: &str,
        stale_sent: ChronoDuration,
    ) -> StoreResult<Vec<ControlCommand>> {
        self.with_conn(|conn| due_commands_conn(conn, node_uuid, stale_sent))
    }

    pub fn mark_command_sent(&self, operation_id: &str) -> StoreResult<()> {
        self.with_tx(|conn| mark_command_sent_conn(conn, operation_id))
    }

    pub fn latest_commands(&self) -> StoreResult<Vec<ControlCommand>> {
        self.with_conn(latest_commands_conn)
    }

    pub fn latest_command_for_node(&self, node_uuid: &str) -> StoreResult<ControlCommand> {
        self.with_conn(|conn| latest_command_for_node_conn(conn, node_uuid))
    }

    pub fn get_command(&self, operation_id: &str) -> StoreResult<ControlCommand> {
        self.with_conn(|conn| get_command_conn(conn, operation_id))
    }

    pub fn ack_command(&self, operation_id: &str, status: &str, last_err: &str) -> StoreResult<()> {
        self.with_tx(|conn| ack_command_conn(conn, operation_id, status, last_err))
    }

    // ---- Settings & Node Profiles ----
    pub fn get_setting(&self, key: &str) -> StoreResult<String> {
        self.with_conn(|conn| get_setting_conn(conn, key))
    }

    pub fn get_settings_batch(&self, keys: &[&str]) -> StoreResult<HashMap<String, String>> {
        self.with_conn(|conn| get_settings_batch_conn(conn, keys))
    }

    pub fn set_setting(&self, key: &str, value: &str) -> StoreResult<()> {
        self.with_tx(|conn| set_setting_conn(conn, key, value))?;
        self.notify_sub_setting_change(key);
        Ok(())
    }

    pub fn delete_setting(&self, key: &str) -> StoreResult<()> {
        self.with_tx(|conn| delete_setting_conn(conn, key))?;
        self.notify_sub_setting_change(key);
        Ok(())
    }

    pub fn open_need_csr_commands(&self) -> StoreResult<Vec<ControlCommand>> {
        self.with_conn(|conn| {
            let sql = format!(
                "SELECT {CMD_COLS} FROM nodemgt_control_commands WHERE kind = 'needCSR' AND status IN (?1, ?2)"
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt
                .query_map(params![CMD_PENDING, CMD_SENT], row_to_command)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn client_share_addrs(
        &self,
        node_uuids: &[String],
    ) -> StoreResult<HashMap<String, (String, String)>> {
        self.with_conn(|conn| {
            let mut out = HashMap::new();
            for uuid in node_uuids {
                let u = uuid.trim();
                if u.is_empty() || out.contains_key(u) {
                    continue;
                }
                let pair: Option<(String, String)> = conn
                    .query_row(
                        "SELECT COALESCE(ipv4, ''), COALESCE(ipv6, '') FROM clients WHERE uuid = ?1 LIMIT 1",
                        [u],
                        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                    )
                    .optional()?;
                if let Some((v4, v6)) = pair {
                    let v4 = v4.trim().to_string();
                    let v6 = v6.trim().to_string();
                    if !v4.is_empty() || !v6.is_empty() {
                        out.insert(u.to_string(), (v4, v6));
                    }
                }
            }
            Ok(out)
        })
    }

    pub fn get_node_profile(&self, node_uuid: &str) -> StoreResult<NodeProfile> {
        self.with_conn(|conn| get_node_profile_conn(conn, node_uuid))
    }

    pub fn node_dial_stack(&self, node_uuid: &str) -> String {
        self.with_conn(|conn| Ok(node_dial_stack_conn(conn, node_uuid)))
            .unwrap_or_else(|_| DIAL_STACK_DUAL.to_string())
    }

    pub fn list_node_profiles(&self) -> StoreResult<Vec<NodeProfile>> {
        self.with_conn(list_node_profiles_conn)
    }

    pub fn upsert_node_profile(&self, node_uuid: &str, dial_stack: &str) -> StoreResult<NodeProfile> {
        self.with_tx(|conn| upsert_node_profile_conn(conn, node_uuid, dial_stack))
    }

    // ---- Snapshots & Node membership ----
    pub fn node_ids_for_user(&self, user_id: &str) -> StoreResult<Vec<String>> {
        self.with_conn(|conn| snapshot::node_ids_for_user_conn(conn, user_id))
    }

    pub fn user_on_node(&self, user_id: &str, node_uuid: &str) -> StoreResult<()> {
        self.with_conn(|conn| snapshot::user_on_node_conn(conn, user_id, node_uuid))
    }

    pub fn node_snapshot(&self, node_uuid: &str) -> StoreResult<Value> {
        self.with_conn(|conn| snapshot::node_snapshot_conn(conn, node_uuid))
    }

    // ---- Cleanup & Delete Node ----
    pub fn cleanup_expired(&self, at: DateTime<Utc>) -> StoreResult<()> {
        self.with_tx(|conn| cleanup_expired_conn(conn, at))
    }

    pub fn delete_node(&self, node_uuid: &str) -> StoreResult<()> {
        self.with_tx(|conn| delete_node_conn(conn, node_uuid))
    }
}

// ===========================================================================
// Shared helpers, Views, Crypto, Audit mapping
// ===========================================================================

pub(crate) fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

pub(crate) fn now() -> DateTime<Utc> {
    Utc::now()
}

pub(crate) fn fmt_opt_ts(t: Option<DateTime<Utc>>) -> Option<String> {
    t.map(format_db_time)
}

pub(crate) fn placeholders(n: usize) -> String {
    let mut s = String::with_capacity(n * 2);
    for i in 0..n {
        if i > 0 {
            s.push(',');
        }
        s.push('?');
    }
    s
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UserIPView {
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub seen_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UserPresence {
    #[serde(default)]
    pub user_id: String,
    #[serde(default)]
    pub online: bool,
    #[serde(default)]
    pub ips: Vec<UserIPView>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UserView {
    #[serde(flatten)]
    pub user: NodeUser,
    pub plan_id: String,
    pub plan_name: String,
    pub uuid: String,
    pub inbound_ids: Vec<String>,
    pub inbound_names: Vec<String>,
    pub assignment_ends_at: Option<DateTime<Utc>>,
    pub online: bool,
    pub online_ips: Vec<UserIPView>,
    pub extra_links: Vec<UserExtraLink>,
}

pub fn normalize_dial_stack(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ipv4" | "ipv4_only" | "useipv4" => DIAL_STACK_IPV4,
        "ipv6" | "ipv6_only" | "useipv6" => DIAL_STACK_IPV6,
        "prefer_ipv4" | "useipv4v6" => DIAL_STACK_PREFER_IPV4,
        "prefer_ipv6" | "useipv6v4" => DIAL_STACK_PREFER_IPV6,
        _ => DIAL_STACK_DUAL,
    }
}

pub fn template_kind_for_client(client: &str) -> &'static str {
    match client {
        "mihomo" | "clash" | "stash" => "clash",
        "surge" | "surge-mac" => "surge",
        "loon" => "loon",
        "sing-box" => "sing-box",
        _ => "",
    }
}

pub fn hash_secret(plain: &str) -> StoreResult<(String, String)> {
    let plain = plain.trim();
    if plain.is_empty() {
        return Err(StoreError::invalid("empty secret"));
    }
    let salt = SaltString::generate(&mut OsRng);
    let params = Params::new(19456, 2, 1, None).map_err(|e| StoreError::internal(e.to_string()))?;
    let argon = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let hash = argon
        .hash_password(plain.as_bytes(), &salt)
        .map_err(|e| StoreError::internal(e.to_string()))?
        .to_string();
    let chars: Vec<char> = plain.chars().collect();
    let hint = if chars.len() > 4 {
        let head: String = chars[..2].iter().collect();
        let tail: String = chars[chars.len() - 2..].iter().collect();
        format!("{head}…{tail}")
    } else {
        plain.to_string()
    };
    Ok((hash, hint))
}

pub fn match_secret(hash: &str, plain: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(plain.as_bytes(), &parsed)
        .is_ok()
}

pub fn hash_token(plain: &str) -> String {
    hex::encode(Sha256::digest(plain.as_bytes()))
}

pub fn random_token(n: usize) -> String {
    let len = if n < 8 { 24 } else { n };
    let mut buf = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

pub fn usage_dedup_op_id(node_uuid: &str, batch_id: &str, user_id: &str) -> String {
    let raw = format!(
        "usage:{}:{}:{}",
        node_uuid.trim(),
        batch_id.trim(),
        user_id.trim()
    );
    hex::encode(Sha256::digest(raw.as_bytes()))
}

pub fn nodemgt_audit_payload(action: &str, target: &str, detail: &str) -> (&'static str, HashMap<String, String>) {
    let key = match action {
        "nodemgt.assign" => "audit.nodemgt_assign",
        "nodemgt.plan.apply" => "audit.nodemgt_plan_apply",
        "nodemgt.unassign" => "audit.nodemgt_unassign",
        "nodemgt.renew" => "audit.nodemgt_renew",
        "nodemgt.topup" => "audit.nodemgt_topup",
        "nodemgt.modify" => "audit.nodemgt_modify",
        "nodemgt.disable" => "audit.nodemgt_disable",
        "nodemgt.inbound.upsert" => "audit.nodemgt_inbound_upsert",
        "nodemgt.inbound.delete" => "audit.nodemgt_inbound_delete",
        "nodemgt.inbound.reorder" => "audit.nodemgt_inbound_reorder",
        "nodemgt.outbound.upsert" => "audit.nodemgt_outbound_upsert",
        "nodemgt.outbound.delete" => "audit.nodemgt_outbound_delete",
        "nodemgt.route.upsert" => "audit.nodemgt_route_upsert",
        "nodemgt.route.delete" => "audit.nodemgt_route_delete",
        "nodemgt.user.upsert" => "audit.nodemgt_user_upsert",
        "nodemgt.user.clearIPs" => "audit.nodemgt_user_clear_ips",
        "nodemgt.user.delete" => "audit.nodemgt_user_delete",
        "nodemgt.user.setStatus" => "audit.nodemgt_user_set_status",
        "nodemgt.credential.issue" => "audit.nodemgt_credential_issue",
        "nodemgt.credential.rotate" => "audit.nodemgt_credential_rotate",
        "nodemgt.credential.revoke" => "audit.nodemgt_credential_revoke",
        "nodemgt.plan.delete" => "audit.nodemgt_plan_delete",
        "nodemgt.plan.upsert" => "audit.nodemgt_plan_upsert",
        "nodemgt.root_cert.issue" => "audit.nodemgt_root_cert_issue",
        "nodemgt.root_cert.delete" => "audit.nodemgt_root_cert_delete",
        "nodemgt.root_cert.set_auto_renew" => "audit.nodemgt_root_cert_auto_renew",
        "nodemgt.cert.set_auto_renew" => "audit.nodemgt_cert_auto_renew",
        "nodemgt.cert.deploy_root" => "audit.nodemgt_cert_deploy_root",
        "nodemgt.cert.bind_file" => "audit.nodemgt_cert_bind_file",
        "nodemgt.cert.issue" => "audit.nodemgt_cert_issue",
        "nodemgt.cert.delete" => "audit.nodemgt_cert_delete",
        "nodemgt.subscription.delete" => "audit.nodemgt_subscription_delete",
        "nodemgt.subscription.upsert" => "audit.nodemgt_subscription_upsert",
        "nodemgt.settings.set" => "audit.nodemgt_settings_set",
        "nodemgt.node.upsert" => "audit.nodemgt_node_upsert",
        "nodemgt.chain.upsert" => "audit.nodemgt_chain_upsert",
        "nodemgt.chain.delete" => "audit.nodemgt_chain_delete",
        "nodemgt.template.upsert" => "audit.nodemgt_template_upsert",
        "nodemgt.template.delete" => "audit.nodemgt_template_delete",
        "nodemgt.template.bind" => "audit.nodemgt_template_bind",
        _ => "audit.nodemgt_action",
    };
    let mut name = detail.trim().to_string();
    if name.is_empty() || name == "nodemgt" {
        name = target.trim().to_string();
    }
    if name == "nodemgt" {
        name.clear();
    }
    let mut params = HashMap::new();
    params.insert("name".to_string(), name);
    params.insert("target".to_string(), target.trim().to_string());
    (key, params)
}

fn nodemgt_log_message(key: &str, params: &HashMap<String, String>) -> String {
    let search = format!(
        "{} {}",
        params.get("name").map(String::as_str).unwrap_or(""),
        params.get("target").map(String::as_str).unwrap_or("")
    )
    .trim()
    .to_string();
    let mut obj = serde_json::Map::new();
    obj.insert("k".into(), json!(key));
    if !params.is_empty() {
        obj.insert("p".into(), json!(params));
    }
    if !search.is_empty() {
        obj.insert("s".into(), json!(search));
    }
    serde_json::to_string(&Value::Object(obj)).unwrap_or_else(|_| key.to_string())
}

// ---- Secret sealing/opening ----

pub(crate) fn seal_inbound_secrets(
    settings_json: &str,
    stream_json: &str,
) -> StoreResult<(String, String)> {
    let mut out_settings = settings_json.to_string();
    if !settings_json.trim().is_empty() {
        if let Ok(Value::Object(mut m)) = serde_json::from_str::<Value>(settings_json) {
            let mut changed = false;
            for key in ["reality_private_key", "ss_password"] {
                if let Some(raw) = m.get(key).and_then(Value::as_str).map(String::from) {
                    if !raw.trim().is_empty() {
                        let enc = secretcrypt::encrypt(&raw).map_err(StoreError::internal)?;
                        if enc != raw {
                            m.insert(key.into(), Value::String(enc));
                            changed = true;
                        }
                    }
                }
            }
            if let Some(Value::Array(accs)) = m.get_mut("accounts") {
                for acc in accs.iter_mut() {
                    if let Some(obj) = acc.as_object_mut() {
                        if let Some(pass) = obj.get("pass").and_then(Value::as_str).map(String::from) {
                            if !pass.trim().is_empty() {
                                let enc = secretcrypt::encrypt(&pass).map_err(StoreError::internal)?;
                                if enc != pass {
                                    obj.insert("pass".into(), Value::String(enc));
                                    changed = true;
                                }
                            }
                        }
                    }
                }
            }
            if changed {
                if let Ok(s) = serde_json::to_string(&Value::Object(m)) {
                    out_settings = s;
                }
            }
        }
    }
    let mut out_stream = stream_json.to_string();
    if !stream_json.trim().is_empty() {
        if let Ok(Value::Object(mut sm)) = serde_json::from_str::<Value>(stream_json) {
            if let Some(Value::Object(reality)) = sm.get_mut("realitySettings") {
                if let Some(pk) = reality.get("privateKey").and_then(Value::as_str).map(String::from) {
                    if !pk.trim().is_empty() {
                        let enc = secretcrypt::encrypt(&pk).map_err(StoreError::internal)?;
                        if enc != pk {
                            reality.insert("privateKey".into(), Value::String(enc));
                            if let Ok(s) = serde_json::to_string(&Value::Object(sm)) {
                                out_stream = s;
                            }
                        }
                    }
                }
            }
        }
    }
    Ok((out_settings, out_stream))
}

pub(crate) fn open_inbound_secrets_strict(mut row: Inbound) -> StoreResult<Inbound> {
    if !row.settings_json.trim().is_empty() && row.settings_json.contains(secretcrypt::PREFIX) {
        if let Ok(Value::Object(mut m)) = serde_json::from_str::<Value>(&row.settings_json) {
            let mut changed = false;
            for key in ["reality_private_key", "ss_password"] {
                if let Some(raw) = m.get(key).and_then(Value::as_str).map(String::from) {
                    if raw.starts_with(secretcrypt::PREFIX) {
                        let plain = secretcrypt::decrypt(&raw)
                            .map_err(|e| StoreError::internal(format!("decrypt inbound {} {key}: {e}", row.id)))?;
                        m.insert(key.into(), Value::String(plain));
                        changed = true;
                    }
                }
            }
            if let Some(Value::Array(accs)) = m.get_mut("accounts") {
                for acc in accs.iter_mut() {
                    if let Some(obj) = acc.as_object_mut() {
                        if let Some(pass) = obj.get("pass").and_then(Value::as_str).map(String::from) {
                            if pass.starts_with(secretcrypt::PREFIX) {
                                let plain = secretcrypt::decrypt(&pass).map_err(|e| {
                                    StoreError::internal(format!(
                                        "decrypt inbound {} account password: {e}",
                                        row.id
                                    ))
                                })?;
                                obj.insert("pass".into(), Value::String(plain));
                                changed = true;
                            }
                        }
                    }
                }
            }
            if changed {
                if let Ok(s) = serde_json::to_string(&Value::Object(m)) {
                    row.settings_json = s;
                }
            }
        }
    }
    if !row.stream_json.trim().is_empty() && row.stream_json.contains(secretcrypt::PREFIX) {
        if let Ok(Value::Object(mut sm)) = serde_json::from_str::<Value>(&row.stream_json) {
            if let Some(Value::Object(reality)) = sm.get_mut("realitySettings") {
                if let Some(pk) = reality.get("privateKey").and_then(Value::as_str).map(String::from) {
                    if pk.starts_with(secretcrypt::PREFIX) {
                        let plain = secretcrypt::decrypt(&pk).map_err(|e| {
                            StoreError::internal(format!(
                                "decrypt inbound {} stream privateKey: {e}",
                                row.id
                            ))
                        })?;
                        reality.insert("privateKey".into(), Value::String(plain));
                        if let Ok(s) = serde_json::to_string(&Value::Object(sm)) {
                            row.stream_json = s;
                        }
                    }
                }
            }
        }
    }
    Ok(row)
}

pub fn open_inbound_secrets(mut row: Inbound) -> Inbound {
    if !row.settings_json.trim().is_empty() && row.settings_json.contains(secretcrypt::PREFIX) {
        if let Ok(Value::Object(mut m)) = serde_json::from_str::<Value>(&row.settings_json) {
            let mut changed = false;
            for key in ["reality_private_key", "ss_password"] {
                if let Some(raw) = m.get(key).and_then(Value::as_str).map(String::from) {
                    if raw.starts_with(secretcrypt::PREFIX) {
                        if let Ok(plain) = secretcrypt::decrypt(&raw) {
                            m.insert(key.into(), Value::String(plain));
                            changed = true;
                        }
                    }
                }
            }
            if let Some(Value::Array(accs)) = m.get_mut("accounts") {
                for acc in accs.iter_mut() {
                    if let Some(obj) = acc.as_object_mut() {
                        if let Some(pass) = obj.get("pass").and_then(Value::as_str).map(String::from) {
                            if pass.starts_with(secretcrypt::PREFIX) {
                                if let Ok(plain) = secretcrypt::decrypt(&pass) {
                                    obj.insert("pass".into(), Value::String(plain));
                                    changed = true;
                                }
                            }
                        }
                    }
                }
            }
            if changed {
                if let Ok(s) = serde_json::to_string(&Value::Object(m)) {
                    row.settings_json = s;
                }
            }
        }
    }
    if !row.stream_json.trim().is_empty() && row.stream_json.contains(secretcrypt::PREFIX) {
        if let Ok(Value::Object(mut sm)) = serde_json::from_str::<Value>(&row.stream_json) {
            if let Some(Value::Object(reality)) = sm.get_mut("realitySettings") {
                if let Some(pk) = reality.get("privateKey").and_then(Value::as_str).map(String::from) {
                    if pk.starts_with(secretcrypt::PREFIX) {
                        if let Ok(plain) = secretcrypt::decrypt(&pk) {
                            reality.insert("privateKey".into(), Value::String(plain));
                            if let Ok(s) = serde_json::to_string(&Value::Object(sm)) {
                                row.stream_json = s;
                            }
                        }
                    }
                }
            }
        }
    }
    row
}

pub(crate) fn seal_outbound_secrets(settings_json: &str) -> StoreResult<String> {
    if settings_json.trim().is_empty() {
        return Ok(settings_json.to_string());
    }
    let Ok(Value::Object(mut m)) = serde_json::from_str::<Value>(settings_json) else {
        return Ok(settings_json.to_string());
    };
    let Some(pass) = m.get("password").and_then(Value::as_str).map(String::from) else {
        return Ok(settings_json.to_string());
    };
    if pass.trim().is_empty() {
        return Ok(settings_json.to_string());
    }
    let enc = secretcrypt::encrypt(&pass).map_err(StoreError::internal)?;
    if enc == pass {
        return Ok(settings_json.to_string());
    }
    m.insert("password".into(), Value::String(enc));
    serde_json::to_string(&Value::Object(m)).map_err(|e| StoreError::internal(e.to_string()))
}

pub(crate) fn open_outbound_secrets_strict(mut row: Outbound) -> StoreResult<Outbound> {
    if row.settings_json.trim().is_empty() || !row.settings_json.contains(secretcrypt::PREFIX) {
        return Ok(row);
    }
    let Ok(Value::Object(mut m)) = serde_json::from_str::<Value>(&row.settings_json) else {
        return Ok(row);
    };
    if let Some(pass) = m.get("password").and_then(Value::as_str).map(String::from) {
        if pass.starts_with(secretcrypt::PREFIX) {
            let plain = secretcrypt::decrypt(&pass).map_err(|e| {
                StoreError::internal(format!("decrypt outbound {} password: {e}", row.id))
            })?;
            m.insert("password".into(), Value::String(plain));
            if let Ok(s) = serde_json::to_string(&Value::Object(m)) {
                row.settings_json = s;
            }
        }
    }
    Ok(row)
}

pub fn open_outbound_secrets(mut row: Outbound) -> Outbound {
    if row.settings_json.trim().is_empty() || !row.settings_json.contains(secretcrypt::PREFIX) {
        return row;
    }
    let Ok(Value::Object(mut m)) = serde_json::from_str::<Value>(&row.settings_json) else {
        return row;
    };
    if let Some(pass) = m.get("password").and_then(Value::as_str).map(String::from) {
        if pass.starts_with(secretcrypt::PREFIX) {
            if let Ok(plain) = secretcrypt::decrypt(&pass) {
                m.insert("password".into(), Value::String(plain));
                if let Ok(s) = serde_json::to_string(&Value::Object(m)) {
                    row.settings_json = s;
                }
            }
        }
    }
    row
}

// ===========================================================================
// Connection-level CRUD implementations
// ===========================================================================

fn keep_created_at_conn(
    conn: &Connection,
    table: &str,
    id: &str,
    created: &mut DateTime<Utc>,
) {
    if !is_zero_time(created) || id.trim().is_empty() {
        return;
    }
    let sql = format!("SELECT created_at FROM {table} WHERE id = ?1");
    if let Ok(Some(raw)) = conn
        .query_row(&sql, [id], |r| r.get::<_, Option<String>>(0))
        .optional()
    {
        if let Some(dt) = parse_db_time_opt(raw) {
            if !is_zero_time(&dt) {
                *created = dt;
            }
        }
    }
}

fn row_to_inbound(r: &rusqlite::Row<'_>) -> rusqlite::Result<Inbound> {
    Ok(Inbound {
        id: r.get(0)?,
        node_uuid: r.get(1)?,
        core: r.get(2)?,
        name: r.get(3)?,
        protocol: r.get(4)?,
        listen: r.get(5)?,
        port: r.get(6)?,
        sort_index: r.get(7)?,
        settings_json: r.get::<_, Option<String>>(8)?.unwrap_or_default(),
        stream_json: r.get::<_, Option<String>>(9)?.unwrap_or_default(),
        enabled: r.get::<_, i64>(10)? != 0,
        revision: r.get::<_, i64>(11)?.max(0) as u64,
        created_at: parse_db_time(r.get(12)?),
        updated_at: parse_db_time(r.get(13)?),
    })
}

pub(crate) fn list_inbounds_conn(conn: &Connection, node_uuid: &str) -> StoreResult<Vec<Inbound>> {
    let mut rows = Vec::new();
    if node_uuid.is_empty() {
        let mut stmt = conn.prepare(
            "SELECT id, node_uuid, core, name, protocol, listen, port, sort_index,
                    settings_json, stream_json, enabled, revision, created_at, updated_at
             FROM nodemgt_inbounds ORDER BY sort_index ASC, created_at ASC",
        )?;
        let iter = stmt.query_map([], row_to_inbound)?;
        for item in iter {
            rows.push(open_inbound_secrets(item?));
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT id, node_uuid, core, name, protocol, listen, port, sort_index,
                    settings_json, stream_json, enabled, revision, created_at, updated_at
             FROM nodemgt_inbounds WHERE node_uuid = ?1 ORDER BY sort_index ASC, created_at ASC",
        )?;
        let iter = stmt.query_map([node_uuid], row_to_inbound)?;
        for item in iter {
            rows.push(open_inbound_secrets(item?));
        }
    }
    Ok(rows)
}

pub(crate) fn next_inbound_sort_index_conn(conn: &Connection, node_uuid: &str) -> i32 {
    let max_val: Option<i32> = if node_uuid.is_empty() {
        conn.query_row("SELECT MAX(sort_index) FROM nodemgt_inbounds", [], |r| r.get(0))
            .ok()
            .flatten()
    } else {
        conn.query_row(
            "SELECT MAX(sort_index) FROM nodemgt_inbounds WHERE node_uuid = ?1",
            [node_uuid],
            |r| r.get(0),
        )
        .ok()
        .flatten()
    };
    max_val.map(|m| m + 1).unwrap_or(1)
}

pub(crate) fn reorder_inbounds_conn(
    conn: &Connection,
    node_uuid: &str,
    ids: &[String],
) -> StoreResult<()> {
    let ts = format_db_time(now());
    for (i, id) in ids.iter().enumerate() {
        let id = id.trim();
        if id.is_empty() {
            continue;
        }
        if node_uuid.is_empty() {
            conn.execute(
                "UPDATE nodemgt_inbounds SET sort_index = ?1, updated_at = ?2 WHERE id = ?3",
                params![(i + 1) as i32, &ts, id],
            )?;
        } else {
            conn.execute(
                "UPDATE nodemgt_inbounds SET sort_index = ?1, updated_at = ?2 WHERE id = ?3 AND node_uuid = ?4",
                params![(i + 1) as i32, &ts, id, node_uuid],
            )?;
        }
    }
    Ok(())
}

pub(crate) fn get_inbound_conn(conn: &Connection, id: &str) -> StoreResult<Inbound> {
    let row = conn
        .query_row(
            "SELECT id, node_uuid, core, name, protocol, listen, port, sort_index,
                    settings_json, stream_json, enabled, revision, created_at, updated_at
             FROM nodemgt_inbounds WHERE id = ?1",
            [id],
            row_to_inbound,
        )
        .optional()?
        .ok_or_else(StoreError::not_found)?;
    Ok(open_inbound_secrets(row))
}

pub(crate) fn upsert_inbound_conn(conn: &Connection, row: &mut Inbound) -> StoreResult<()> {
    if row.id.is_empty() {
        row.id = new_id();
    }
    if row.core.is_empty() {
        row.core = CORE_XRAY.to_string();
    }
    if row.listen.trim().is_empty() {
        row.listen = inboundcfg::listen_for_stack(&inboundcfg::parse(&row.settings_json).stack, "");
    }
    route::validate_user_routes_against_inbound_conn(conn, row)?;
    keep_created_at_conn(conn, "nodemgt_inbounds", &row.id, &mut row.created_at);
    row.updated_at = now();
    if is_zero_time(&row.created_at) {
        row.created_at = row.updated_at;
    }
    let (sealed_settings, sealed_stream) = seal_inbound_secrets(&row.settings_json, &row.stream_json)?;
    conn.execute(
        "INSERT INTO nodemgt_inbounds
            (id, node_uuid, core, name, protocol, listen, port, sort_index,
             settings_json, stream_json, enabled, revision, created_at, updated_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
         ON CONFLICT(id) DO UPDATE SET
            node_uuid=excluded.node_uuid, core=excluded.core, name=excluded.name,
            protocol=excluded.protocol, listen=excluded.listen, port=excluded.port,
            sort_index=excluded.sort_index, settings_json=excluded.settings_json,
            stream_json=excluded.stream_json, enabled=excluded.enabled,
            revision=excluded.revision, created_at=excluded.created_at, updated_at=excluded.updated_at",
        params![
            &row.id,
            &row.node_uuid,
            &row.core,
            &row.name,
            &row.protocol,
            &row.listen,
            row.port,
            row.sort_index,
            &sealed_settings,
            &sealed_stream,
            if row.enabled { 1 } else { 0 },
            row.revision as i64,
            format_db_time(row.created_at),
            format_db_time(row.updated_at),
        ],
    )?;
    Ok(())
}

pub(crate) fn delete_inbound_conn(conn: &Connection, id: &str) -> StoreResult<()> {
    let id = id.trim();
    if id.is_empty() {
        return Err(StoreError::not_found());
    }
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM nodemgt_inbounds WHERE id = ?1",
        [id],
        |r| r.get(0),
    )?;
    if count == 0 {
        return Err(StoreError::not_found());
    }
    let _ = chain::detach_inbound_chains_conn(conn, id)?;
    conn.execute("DELETE FROM nodemgt_grants WHERE inbound_id = ?1", [id])?;
    conn.execute("DELETE FROM nodemgt_inbounds WHERE id = ?1", [id])?;
    Ok(())
}

// ---- Outbounds ----

pub(crate) fn reserved_outbound_tag(name: &str) -> bool {
    matches!(name.trim().to_ascii_lowercase().as_str(), "direct" | "block")
}

fn row_to_outbound(r: &rusqlite::Row<'_>) -> rusqlite::Result<Outbound> {
    Ok(Outbound {
        id: r.get(0)?,
        node_uuid: r.get(1)?,
        core: r.get(2)?,
        name: r.get(3)?,
        protocol: r.get(4)?,
        settings_json: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
        enabled: r.get::<_, i64>(6)? != 0,
        revision: r.get::<_, i64>(7)?.max(0) as u64,
        created_at: parse_db_time(r.get(8)?),
        updated_at: parse_db_time(r.get(9)?),
    })
}

pub(crate) fn list_outbounds_conn(conn: &Connection, node_uuid: &str) -> StoreResult<Vec<Outbound>> {
    let mut rows = Vec::new();
    if node_uuid.is_empty() {
        let mut stmt = conn.prepare(
            "SELECT id, node_uuid, core, name, protocol, settings_json, enabled, revision, created_at, updated_at
             FROM nodemgt_outbounds ORDER BY created_at ASC",
        )?;
        for item in stmt.query_map([], row_to_outbound)? {
            rows.push(open_outbound_secrets(item?));
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT id, node_uuid, core, name, protocol, settings_json, enabled, revision, created_at, updated_at
             FROM nodemgt_outbounds WHERE node_uuid = ?1 ORDER BY created_at ASC",
        )?;
        for item in stmt.query_map([node_uuid], row_to_outbound)? {
            rows.push(open_outbound_secrets(item?));
        }
    }
    Ok(rows)
}

pub(crate) fn get_outbound_conn(conn: &Connection, id: &str) -> StoreResult<Outbound> {
    let row = conn
        .query_row(
            "SELECT id, node_uuid, core, name, protocol, settings_json, enabled, revision, created_at, updated_at
             FROM nodemgt_outbounds WHERE id = ?1",
            [id],
            row_to_outbound,
        )
        .optional()?
        .ok_or_else(StoreError::not_found)?;
    Ok(open_outbound_secrets(row))
}

pub(crate) fn upsert_outbound_conn(conn: &Connection, row: &mut Outbound) -> StoreResult<()> {
    row.name = row.name.trim().to_string();
    row.node_uuid = row.node_uuid.trim().to_string();
    if row.name.is_empty() || row.node_uuid.is_empty() {
        return Err(StoreError::invalid("name and node required"));
    }
    if reserved_outbound_tag(&row.name) {
        return Err(StoreError::invalid("outbound_tag_reserved"));
    }
    if !row.enabled && !row.id.trim().is_empty() {
        match get_outbound_conn(conn, &row.id) {
            Ok(existing) if existing.enabled => {
                route::outbound_used_by_enabled_ha_conn(conn, &row.id)?;
            }
            Ok(_) => {}
            Err(e) if e.is_not_found() => {}
            Err(e) => return Err(e),
        }
    }
    if !chain::settings_flag(&row.settings_json, "chain_managed")
        && !chain::settings_flag(&row.settings_json, "route_managed")
    {
        for key in ["source_inbound_id", "landing_inbound_id"] {
            let id = chain::settings_string(&row.settings_json, key);
            if !id.is_empty() && chain::inbound_bound_to_chain_conn(conn, &id) {
                return Err(StoreError::conflict("chain_in_use"));
            }
        }
    }
    let dup: i64 = if row.id.trim().is_empty() {
        conn.query_row(
            "SELECT COUNT(*) FROM nodemgt_outbounds WHERE node_uuid = ?1 AND name = ?2",
            params![&row.node_uuid, &row.name],
            |r| r.get(0),
        )?
    } else {
        conn.query_row(
            "SELECT COUNT(*) FROM nodemgt_outbounds WHERE node_uuid = ?1 AND name = ?2 AND id <> ?3",
            params![&row.node_uuid, &row.name, &row.id],
            |r| r.get(0),
        )?
    };
    if dup > 0 {
        return Err(StoreError::conflict("outbound_tag_duplicate"));
    }
    if row.id.is_empty() {
        row.id = new_id();
    }
    if row.core.is_empty() {
        row.core = CORE_XRAY.to_string();
    }
    keep_created_at_conn(conn, "nodemgt_outbounds", &row.id, &mut row.created_at);
    row.updated_at = now();
    if is_zero_time(&row.created_at) {
        row.created_at = row.updated_at;
    }
    let sealed = seal_outbound_secrets(&row.settings_json)?;
    conn.execute(
        "INSERT INTO nodemgt_outbounds
            (id, node_uuid, core, name, protocol, settings_json, enabled, revision, created_at, updated_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
         ON CONFLICT(id) DO UPDATE SET
            node_uuid=excluded.node_uuid, core=excluded.core, name=excluded.name,
            protocol=excluded.protocol, settings_json=excluded.settings_json,
            enabled=excluded.enabled, revision=excluded.revision,
            created_at=excluded.created_at, updated_at=excluded.updated_at",
        params![
            &row.id,
            &row.node_uuid,
            &row.core,
            &row.name,
            &row.protocol,
            &sealed,
            if row.enabled { 1 } else { 0 },
            row.revision as i64,
            format_db_time(row.created_at),
            format_db_time(row.updated_at),
        ],
    )?;
    Ok(())
}

pub(crate) fn delete_outbound_conn(conn: &Connection, id: &str) -> StoreResult<()> {
    let id = id.trim();
    if id.is_empty() {
        return Err(StoreError::invalid(""));
    }
    if chain::chain_managed_outbound_conn(conn, id) || route::route_managed_outbound_conn(conn, id) {
        return Err(StoreError::conflict("chain_managed"));
    }
    let n = conn.execute("DELETE FROM nodemgt_outbounds WHERE id = ?1", [id])?;
    if n == 0 {
        return Err(StoreError::not_found());
    }
    route::delete_routes_using_outbound_conn(conn, id)
}

pub(crate) fn resolve_probe_core_conn(conn: &Connection, out: &Outbound) -> String {
    let proto = out.protocol.trim().to_ascii_lowercase();
    if matches!(
        proto.as_str(),
        "hysteria2" | "tuic" | "anytls" | "urltest" | "failover"
    ) {
        return CORE_SING_BOX.to_string();
    }
    let pref = out.core.trim().to_ascii_lowercase();
    let Ok(inbounds) = list_inbounds_conn(conn, &out.node_uuid) else {
        return pref;
    };
    let mut enabled_cores = HashSet::new();
    for inb in inbounds {
        if !inb.enabled {
            continue;
        }
        let c = inb.core.trim().to_ascii_lowercase();
        enabled_cores.insert(if c.is_empty() {
            CORE_XRAY.to_string()
        } else {
            c
        });
    }
    if !pref.is_empty() && enabled_cores.contains(&pref) {
        return pref;
    }
    if !enabled_cores.is_empty() {
        return String::new();
    }
    pref
}

// ---- Routes ----

pub(crate) fn route_rule_inbound_id(rule_json: &str) -> String {
    serde_json::from_str::<Value>(rule_json)
        .ok()
        .and_then(|v| v.get("inbound_id").and_then(Value::as_str).map(|s| s.trim().to_string()))
        .unwrap_or_default()
}

pub(crate) fn route_rule_outbound_id(rule_json: &str) -> String {
    serde_json::from_str::<Value>(rule_json)
        .ok()
        .and_then(|v| v.get("outbound_id").and_then(Value::as_str).map(|s| s.trim().to_string()))
        .unwrap_or_default()
}

fn row_to_route(r: &rusqlite::Row<'_>) -> rusqlite::Result<Route> {
    Ok(Route {
        id: r.get(0)?,
        node_uuid: r.get(1)?,
        name: r.get(2)?,
        priority: r.get(3)?,
        rule_json: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        enabled: r.get::<_, i64>(5)? != 0,
        revision: r.get::<_, i64>(6)?.max(0) as u64,
        created_at: parse_db_time(r.get(7)?),
        updated_at: parse_db_time(r.get(8)?),
    })
}

pub(crate) fn list_routes_conn(conn: &Connection, node_uuid: &str) -> StoreResult<Vec<Route>> {
    let mut rows = Vec::new();
    if node_uuid.is_empty() {
        let mut stmt = conn.prepare(
            "SELECT id, node_uuid, name, priority, rule_json, enabled, revision, created_at, updated_at
             FROM nodemgt_routes ORDER BY priority ASC, created_at ASC",
        )?;
        for item in stmt.query_map([], row_to_route)? {
            rows.push(item?);
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT id, node_uuid, name, priority, rule_json, enabled, revision, created_at, updated_at
             FROM nodemgt_routes WHERE node_uuid = ?1 ORDER BY priority ASC, created_at ASC",
        )?;
        for item in stmt.query_map([node_uuid], row_to_route)? {
            rows.push(item?);
        }
    }
    Ok(rows)
}

pub(crate) fn get_route_conn(conn: &Connection, id: &str) -> StoreResult<Route> {
    conn.query_row(
        "SELECT id, node_uuid, name, priority, rule_json, enabled, revision, created_at, updated_at
         FROM nodemgt_routes WHERE id = ?1",
        [id],
        row_to_route,
    )
    .optional()?
    .ok_or_else(StoreError::not_found)
}

pub(crate) fn upsert_route_conn(conn: &Connection, row: &mut Route) -> StoreResult<()> {
    route::normalize_and_validate_route_users_conn(conn, row)?;
    if !chain::settings_flag(&row.rule_json, "chain_managed") {
        let id = route_rule_inbound_id(&row.rule_json);
        if !id.is_empty()
            && chain::inbound_bound_to_chain_conn(conn, &id)
            && !route::route_has_user_constraint(&row.rule_json)
        {
            return Err(StoreError::conflict("chain_in_use"));
        }
    }
    if row.id.is_empty() {
        row.id = new_id();
    }
    keep_created_at_conn(conn, "nodemgt_routes", &row.id, &mut row.created_at);
    row.updated_at = now();
    if is_zero_time(&row.created_at) {
        row.created_at = row.updated_at;
    }
    conn.execute(
        "INSERT INTO nodemgt_routes
            (id, node_uuid, name, priority, rule_json, enabled, revision, created_at, updated_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)
         ON CONFLICT(id) DO UPDATE SET
            node_uuid=excluded.node_uuid, name=excluded.name, priority=excluded.priority,
            rule_json=excluded.rule_json, enabled=excluded.enabled, revision=excluded.revision,
            created_at=excluded.created_at, updated_at=excluded.updated_at",
        params![
            &row.id,
            &row.node_uuid,
            &row.name,
            row.priority,
            &row.rule_json,
            if row.enabled { 1 } else { 0 },
            row.revision as i64,
            format_db_time(row.created_at),
            format_db_time(row.updated_at),
        ],
    )?;
    Ok(())
}

pub(crate) fn delete_route_conn(conn: &Connection, id: &str) -> StoreResult<()> {
    if chain::chain_managed_route_conn(conn, id) {
        return Err(StoreError::conflict("chain_managed"));
    }
    let row = get_route_conn(conn, id)?;
    let group_id = chain::settings_string(&row.rule_json, "group_outbound_id");
    let n = conn.execute("DELETE FROM nodemgt_routes WHERE id = ?1", [id])?;
    if n == 0 {
        return Err(StoreError::not_found());
    }
    route::drop_route_group_conn(conn, &group_id)
}

// ---- Users, Grants, Presence, Extra Links ----

pub(crate) fn row_to_user(r: &rusqlite::Row<'_>) -> rusqlite::Result<NodeUser> {
    Ok(NodeUser {
        id: r.get(0)?,
        node_uuid: r.get(1)?,
        username: r.get(2)?,
        display_name: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        kind: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        status: r.get(5)?,
        expires_at: parse_db_time_opt(r.get(6)?),
        traffic_reset_day: r.get(7)?,
        traffic_reset_cycle: r.get::<_, Option<String>>(8)?.unwrap_or_default(),
        rate_limit_bps: r.get(9)?,
        device_limit: r.get(10)?,
        quota_bytes: r.get(11)?,
        used_bytes: r.get(12)?,
        last_usage_op: r.get::<_, Option<String>>(13)?.unwrap_or_default(),
        flow: r.get::<_, Option<String>>(14)?.unwrap_or_default(),
        shared_pool_id: r.get::<_, Option<String>>(15)?.unwrap_or_default(),
        last_seen_at: parse_db_time_opt(r.get(16)?),
        ips_cleared_at: parse_db_time_opt(r.get(17)?),
        created_at: parse_db_time(r.get(18)?),
        updated_at: parse_db_time(r.get(19)?),
    })
}

pub(crate) const USER_SELECT_COLS: &str =
    "id, node_uuid, username, display_name, kind, status, expires_at,
     traffic_reset_day, traffic_reset_cycle, rate_limit_bps, device_limit,
     quota_bytes, used_bytes, last_usage_op, flow, shared_pool_id,
     last_seen_at, ips_cleared_at, created_at, updated_at";

pub(crate) fn list_users_conn(conn: &Connection, node_uuid: &str) -> StoreResult<Vec<NodeUser>> {
    let mut rows = Vec::new();
    if node_uuid.is_empty() {
        let sql = format!("SELECT {USER_SELECT_COLS} FROM nodemgt_node_users ORDER BY created_at ASC");
        let mut stmt = conn.prepare(&sql)?;
        for item in stmt.query_map([], row_to_user)? {
            rows.push(item?);
        }
    } else {
        let sql = format!(
            "SELECT {USER_SELECT_COLS} FROM nodemgt_node_users WHERE node_uuid = ?1 ORDER BY created_at ASC"
        );
        let mut stmt = conn.prepare(&sql)?;
        for item in stmt.query_map([node_uuid], row_to_user)? {
            rows.push(item?);
        }
    }
    Ok(rows)
}

pub(crate) fn get_user_conn(conn: &Connection, id: &str) -> StoreResult<NodeUser> {
    let sql = format!("SELECT {USER_SELECT_COLS} FROM nodemgt_node_users WHERE id = ?1");
    conn.query_row(&sql, [id], row_to_user)
        .optional()?
        .ok_or_else(StoreError::not_found)
}

pub(crate) fn upsert_user_conn(conn: &Connection, row: &mut NodeUser) -> StoreResult<()> {
    if row.username.trim().is_empty() {
        return Err(StoreError::invalid("username required"));
    }
    if row.id.is_empty() {
        row.id = new_id();
    }
    if row.status.is_empty() {
        row.status = USER_ACTIVE.to_string();
    }
    if row.device_limit < 0 {
        row.device_limit = 0;
    }
    keep_created_at_conn(conn, "nodemgt_node_users", &row.id, &mut row.created_at);
    row.updated_at = now();
    if is_zero_time(&row.created_at) {
        row.created_at = row.updated_at;
    }
    // Omit ips_cleared_at and last_usage_op on UPDATE (1:1 Go Omit("IPsClearedAt", "LastUsageOp").Save)
    conn.execute(
        "INSERT INTO nodemgt_node_users
            (id, node_uuid, username, display_name, kind, status, expires_at,
             traffic_reset_day, traffic_reset_cycle, rate_limit_bps, device_limit,
             quota_bytes, used_bytes, flow, shared_pool_id, last_seen_at, created_at, updated_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)
         ON CONFLICT(id) DO UPDATE SET
            node_uuid=excluded.node_uuid, username=excluded.username, display_name=excluded.display_name,
            kind=excluded.kind, status=excluded.status, expires_at=excluded.expires_at,
            traffic_reset_day=excluded.traffic_reset_day, traffic_reset_cycle=excluded.traffic_reset_cycle,
            rate_limit_bps=excluded.rate_limit_bps, device_limit=excluded.device_limit,
            quota_bytes=excluded.quota_bytes, used_bytes=excluded.used_bytes,
            flow=excluded.flow, shared_pool_id=excluded.shared_pool_id,
            last_seen_at=excluded.last_seen_at, created_at=excluded.created_at, updated_at=excluded.updated_at",
        params![
            &row.id,
            &row.node_uuid,
            &row.username,
            &row.display_name,
            &row.kind,
            &row.status,
            fmt_opt_ts(row.expires_at),
            row.traffic_reset_day,
            &row.traffic_reset_cycle,
            row.rate_limit_bps,
            row.device_limit,
            row.quota_bytes,
            row.used_bytes,
            &row.flow,
            &row.shared_pool_id,
            fmt_opt_ts(row.last_seen_at),
            format_db_time(row.created_at),
            format_db_time(row.updated_at),
        ],
    )?;
    Ok(())
}

pub(crate) fn save_user_profile_conn(conn: &Connection, row: &mut NodeUser) -> StoreResult<()> {
    if row.id.trim().is_empty() {
        return upsert_user_conn(conn, row);
    }
    match get_user_conn(conn, &row.id) {
        Err(e) if e.is_not_found() => return upsert_user_conn(conn, row),
        Err(e) => return Err(e),
        Ok(existing) => {
            let kind = if !row.kind.trim().is_empty() {
                row.kind.clone()
            } else {
                existing.kind
            };
            let status = if !row.status.trim().is_empty() {
                row.status.clone()
            } else {
                existing.status
            };
            let node_uuid = if !row.node_uuid.trim().is_empty() {
                row.node_uuid.clone()
            } else {
                existing.node_uuid
            };
            conn.execute(
                "UPDATE nodemgt_node_users
                 SET username = ?1, display_name = ?2, flow = ?3,
                     rate_limit_bps = ?4, device_limit = ?5,
                     kind = ?6, status = ?7, node_uuid = ?8, updated_at = ?9
                 WHERE id = ?10",
                params![
                    &row.username,
                    &row.display_name,
                    &row.flow,
                    row.rate_limit_bps,
                    row.device_limit,
                    &kind,
                    &status,
                    &node_uuid,
                    format_db_time(now()),
                    &row.id,
                ],
            )?;
            Ok(())
        }
    }
}

pub(crate) fn set_user_expiry_and_reset_conn(
    conn: &Connection,
    id: &str,
    expires: Option<DateTime<Utc>>,
    reset_day: i32,
    mut at: DateTime<Utc>,
) -> StoreResult<()> {
    if !(0..=31).contains(&reset_day) {
        return Err(StoreError::invalid("traffic_reset_day"));
    }
    if is_zero_time(&at) {
        at = now();
    }
    let user = get_user_conn(conn, id)?;
    let cycle = if reset_day < 1 {
        String::new()
    } else if user.traffic_reset_day != reset_day {
        trafficreset::Schedule::from_fields(Some(reset_day), "", "").cycle_key(at)
    } else {
        user.traffic_reset_cycle
    };
    conn.execute(
        "UPDATE nodemgt_node_users
         SET traffic_reset_day = ?1, traffic_reset_cycle = ?2, expires_at = ?3, updated_at = ?4
         WHERE id = ?5",
        params![reset_day, &cycle, fmt_opt_ts(expires), format_db_time(at), id],
    )?;
    let asgs = list_assignments_conn(conn, id)?;
    if let Some(first) = asgs.first() {
        conn.execute(
            "UPDATE nodemgt_assignments SET ends_at = ?1 WHERE id = ?2",
            params![fmt_opt_ts(expires), &first.id],
        )?;
    }
    Ok(())
}

pub(crate) fn list_monthly_reset_users_conn(conn: &Connection) -> StoreResult<Vec<NodeUser>> {
    let sql = format!(
        "SELECT {USER_SELECT_COLS} FROM nodemgt_node_users
         WHERE traffic_reset_day >= 1 AND traffic_reset_day <= 31 ORDER BY id ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = Vec::new();
    for item in stmt.query_map([], row_to_user)? {
        rows.push(item?);
    }
    Ok(rows)
}

pub(crate) fn apply_user_traffic_reset_conn(
    conn: &Connection,
    id: &str,
    mut at: DateTime<Utc>,
) -> StoreResult<bool> {
    let user = get_user_conn(conn, id)?;
    if !(1..=31).contains(&user.traffic_reset_day) {
        return Ok(false);
    }
    if is_zero_time(&at) {
        at = now();
    }
    let key = trafficreset::Schedule::from_fields(Some(user.traffic_reset_day), "", "").cycle_key(at);
    if key.is_empty() || key == user.traffic_reset_cycle {
        return Ok(false);
    }
    conn.execute(
        "UPDATE nodemgt_node_users
         SET used_bytes = 0, traffic_reset_cycle = ?1, updated_at = ?2
         WHERE id = ?3",
        params![&key, format_db_time(at), &user.id],
    )?;
    Ok(true)
}

pub(crate) fn delete_user_conn(conn: &Connection, id: &str) -> StoreResult<()> {
    conn.execute("DELETE FROM nodemgt_credentials WHERE user_id = ?1", [id])?;
    conn.execute("DELETE FROM nodemgt_assignments WHERE user_id = ?1", [id])?;
    conn.execute("DELETE FROM nodemgt_quota_ledger WHERE user_id = ?1", [id])?;
    conn.execute(
        "DELETE FROM nodemgt_subscription_template_bindings
         WHERE scope = 'subscription' AND scope_id IN (SELECT id FROM nodemgt_subscriptions WHERE user_id = ?1)",
        [id],
    )?;
    conn.execute("DELETE FROM nodemgt_subscriptions WHERE user_id = ?1", [id])?;
    conn.execute("DELETE FROM nodemgt_grants WHERE user_id = ?1", [id])?;
    conn.execute("DELETE FROM nodemgt_user_ips WHERE user_id = ?1", [id])?;
    conn.execute("DELETE FROM nodemgt_user_extra_links WHERE user_id = ?1", [id])?;
    let n = conn.execute("DELETE FROM nodemgt_node_users WHERE id = ?1", [id])?;
    if n == 0 {
        return Err(StoreError::not_found());
    }
    Ok(())
}

pub(crate) fn set_user_status_conn(conn: &Connection, id: &str, status: &str) -> StoreResult<()> {
    if !matches!(status, USER_ACTIVE | USER_DISABLED | USER_EXPIRED) {
        return Err(StoreError::invalid("status"));
    }
    let n = conn.execute(
        "UPDATE nodemgt_node_users SET status = ?1, updated_at = ?2 WHERE id = ?3",
        params![status, format_db_time(now()), id],
    )?;
    if n == 0 {
        return Err(StoreError::not_found());
    }
    Ok(())
}

pub(crate) fn replace_grants_conn(
    conn: &Connection,
    user_id: &str,
    inbound_ids: &[String],
) -> StoreResult<()> {
    conn.execute("DELETE FROM nodemgt_grants WHERE user_id = ?1", [user_id])?;
    let mut seen = HashSet::new();
    let ts = format_db_time(now());
    for raw in inbound_ids {
        let iid = raw.trim();
        if iid.is_empty() || !seen.insert(iid.to_string()) {
            continue;
        }
        conn.execute(
            "INSERT INTO nodemgt_grants (id, user_id, inbound_id, created_at) VALUES (?1,?2,?3,?4)",
            params![new_id(), user_id, iid, &ts],
        )?;
    }
    Ok(())
}

pub(crate) fn list_grants_conn(conn: &Connection, user_id: &str) -> StoreResult<Vec<Grant>> {
    let mut rows = Vec::new();
    let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<Grant> {
        Ok(Grant {
            id: r.get(0)?,
            user_id: r.get(1)?,
            inbound_id: r.get(2)?,
            created_at: parse_db_time(r.get(3)?),
        })
    };
    if user_id.is_empty() {
        let mut stmt = conn.prepare(
            "SELECT id, user_id, inbound_id, created_at FROM nodemgt_grants ORDER BY created_at ASC",
        )?;
        for item in stmt.query_map([], map_row)? {
            rows.push(item?);
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT id, user_id, inbound_id, created_at FROM nodemgt_grants WHERE user_id = ?1 ORDER BY created_at ASC",
        )?;
        for item in stmt.query_map([user_id], map_row)? {
            rows.push(item?);
        }
    }
    Ok(rows)
}

pub(crate) fn public_client_ip(addr: &str) -> String {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let parsed_ip: Option<IpAddr> = if let Ok(sa) = trimmed.parse::<std::net::SocketAddr>() {
        Some(sa.ip())
    } else {
        trimmed
            .trim_matches(|c| c == '[' || c == ']')
            .parse::<IpAddr>()
            .ok()
    };
    let Some(ip) = parsed_ip else {
        return String::new();
    };
    if ip.is_loopback() || ip.is_unspecified() {
        return String::new();
    }
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.to_string()
            } else {
                v6.to_string()
            }
        }
    }
}

fn user_online(last: Option<DateTime<Utc>>, at: DateTime<Utc>) -> bool {
    match last {
        Some(ts) if !is_zero_time(&ts) => (at - ts) <= ChronoDuration::seconds(PRESENCE_FRESH_SECS),
        _ => false,
    }
}

fn concurrent_user_ips(ips: &[UserIPView], at: DateTime<Utc>) -> Vec<UserIPView> {
    let mut best: HashMap<String, UserIPView> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    for ip in ips {
        if !user_online(Some(ip.seen_at), at) {
            continue;
        }
        if let Some(prev) = best.get_mut(&ip.ip) {
            if ip.seen_at > prev.seen_at {
                *prev = ip.clone();
            }
            continue;
        }
        order.push(ip.ip.clone());
        best.insert(ip.ip.clone(), ip.clone());
    }
    order
        .into_iter()
        .filter_map(|addr| best.remove(&addr))
        .collect()
}

pub(crate) fn list_user_views_conn(conn: &Connection, node_uuid: &str) -> StoreResult<Vec<UserView>> {
    let users = list_users_conn(conn, node_uuid)?;
    user_views_conn(conn, users)
}

pub(crate) fn get_user_view_conn(conn: &Connection, id: &str) -> StoreResult<UserView> {
    let user = get_user_conn(conn, id)?;
    let mut views = user_views_conn(conn, vec![user])?;
    if views.is_empty() {
        return Err(StoreError::not_found());
    }
    Ok(views.remove(0))
}

fn user_views_conn(conn: &Connection, users: Vec<NodeUser>) -> StoreResult<Vec<UserView>> {
    let filtered: Vec<NodeUser> = users
        .into_iter()
        .filter(|u| !is_relay_user(&u.kind, &u.username))
        .collect();
    if filtered.is_empty() {
        return Ok(Vec::new());
    }
    let user_ids: Vec<String> = filtered.iter().map(|u| u.id.clone()).collect();

    let mut uuid_by_user: HashMap<String, String> = HashMap::new();
    let mut grants_by_user: HashMap<String, Vec<Grant>> = HashMap::new();
    let mut inbound_id_set: HashSet<String> = HashSet::new();
    let mut latest_asg: HashMap<String, Assignment> = HashMap::new();
    let mut plan_id_set: HashSet<String> = HashSet::new();
    let mut ips_by_user: HashMap<String, Vec<UserIPView>> = HashMap::new();
    let mut extras_by_user: HashMap<String, Vec<UserExtraLink>> = HashMap::new();

    for chunk in user_ids.chunks(SQLITE_CHUNK_SIZE) {
        let ph = placeholders(chunk.len());
        let p: Vec<&dyn rusqlite::ToSql> = chunk.iter().map(|s| s as &dyn rusqlite::ToSql).collect();

        // Credentials
        let sql = format!(
            "SELECT user_id, uuid, enabled FROM nodemgt_credentials WHERE user_id IN ({ph}) ORDER BY created_at ASC"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(p.as_slice(), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                r.get::<_, i64>(2)? != 0,
            ))
        })?;
        for item in rows {
            let (uid, cuuid, enabled) = item?;
            if enabled && !cuuid.is_empty() && !uuid_by_user.contains_key(&uid) {
                uuid_by_user.insert(uid, cuuid);
            }
        }

        // Grants
        let sql = format!(
            "SELECT id, user_id, inbound_id, created_at FROM nodemgt_grants WHERE user_id IN ({ph}) ORDER BY created_at ASC"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(p.as_slice(), |r| {
            Ok(Grant {
                id: r.get(0)?,
                user_id: r.get(1)?,
                inbound_id: r.get(2)?,
                created_at: parse_db_time(r.get(3)?),
            })
        })?;
        for item in rows {
            let g = item?;
            if !g.inbound_id.is_empty() {
                inbound_id_set.insert(g.inbound_id.clone());
            }
            grants_by_user.entry(g.user_id.clone()).or_default().push(g);
        }

        // Assignments
        let sql = format!(
            "SELECT id, user_id, plan_id, starts_at, ends_at, traffic_bytes, rate_limit_bps, device_limit, operation_id, created_at, updated_at
             FROM nodemgt_assignments WHERE user_id IN ({ph}) ORDER BY created_at DESC"
        );
        let mut stmt = conn.prepare(&sql)?;
        for item in stmt.query_map(p.as_slice(), row_to_assignment)? {
            let a = item?;
            if !latest_asg.contains_key(&a.user_id) {
                if !a.plan_id.is_empty() {
                    plan_id_set.insert(a.plan_id.clone());
                }
                latest_asg.insert(a.user_id.clone(), a);
            }
        }

        // User IPs
        let sql = format!(
            "SELECT user_id, ip, seen_at FROM nodemgt_user_ips WHERE user_id IN ({ph}) ORDER BY seen_at DESC"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(p.as_slice(), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                parse_db_time(r.get(2)?),
            ))
        })?;
        for item in rows {
            let (uid, ip, seen_at) = item?;
            if public_client_ip(&ip).is_empty() {
                continue;
            }
            ips_by_user
                .entry(uid)
                .or_default()
                .push(UserIPView { ip, seen_at });
        }

        // Extra links
        let sql = format!(
            "SELECT id, user_id, kind, value, remark, name_prefix, enabled, expires_at, sort_index, last_fetch_at, last_fetch_error, created_at
             FROM nodemgt_user_extra_links WHERE user_id IN ({ph}) ORDER BY sort_index ASC, created_at ASC"
        );
        let mut stmt = conn.prepare(&sql)?;
        for item in stmt.query_map(p.as_slice(), row_to_extra_link)? {
            let link = item?;
            extras_by_user.entry(link.user_id.clone()).or_default().push(link);
        }
    }

    let mut inbound_names: HashMap<String, String> = HashMap::new();
    let inbound_ids: Vec<String> = inbound_id_set.into_iter().collect();
    for chunk in inbound_ids.chunks(SQLITE_CHUNK_SIZE) {
        let ph = placeholders(chunk.len());
        let p: Vec<&dyn rusqlite::ToSql> = chunk.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
        let sql = format!("SELECT id, name FROM nodemgt_inbounds WHERE id IN ({ph})");
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(p.as_slice(), |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        for item in rows {
            let (id, name) = item?;
            inbound_names.insert(id, name);
        }
    }

    let mut plan_by_id: HashMap<String, Plan> = HashMap::new();
    let plan_ids: Vec<String> = plan_id_set.into_iter().collect();
    for chunk in plan_ids.chunks(SQLITE_CHUNK_SIZE) {
        let ph = placeholders(chunk.len());
        let p: Vec<&dyn rusqlite::ToSql> = chunk.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
        let sql = format!(
            "SELECT id, name, traffic_bytes, duration_days, rate_limit_bps, device_limit, shared_pool, created_at, updated_at
             FROM nodemgt_plans WHERE id IN ({ph})"
        );
        let mut stmt = conn.prepare(&sql)?;
        for item in stmt.query_map(p.as_slice(), row_to_plan)? {
            let plan = item?;
            plan_by_id.insert(plan.id.clone(), plan);
        }
    }

    let at = now();
    let mut out = Vec::with_capacity(filtered.len());
    for user in filtered {
        let uid = user.id.clone();
        let mut view = UserView {
            user,
            plan_id: String::new(),
            plan_name: String::new(),
            uuid: uuid_by_user.remove(&uid).unwrap_or_default(),
            inbound_ids: Vec::new(),
            inbound_names: Vec::new(),
            assignment_ends_at: None,
            online: false,
            online_ips: Vec::new(),
            extra_links: extras_by_user.remove(&uid).unwrap_or_default(),
        };
        if let Some(grants) = grants_by_user.get(&uid) {
            for g in grants {
                view.inbound_ids.push(g.inbound_id.clone());
                if let Some(name) = inbound_names.get(&g.inbound_id) {
                    view.inbound_names.push(name.clone());
                }
            }
        }
        if let Some(asg) = latest_asg.get(&uid) {
            view.plan_id = asg.plan_id.clone();
            view.assignment_ends_at = asg.ends_at;
            if let Some(plan) = plan_by_id.get(&asg.plan_id) {
                view.plan_name = plan.name.clone();
                if view.user.rate_limit_bps <= 0
                    && asg.ends_at.map(|e| e > at).unwrap_or(true)
                {
                    view.user.rate_limit_bps = plan.rate_limit_bps;
                }
            }
        }
        view.online = user_online(view.user.last_seen_at, at);
        if view.online {
            if let Some(ips) = ips_by_user.get(&uid) {
                view.online_ips = concurrent_user_ips(ips, at);
            }
        }
        out.push(view);
    }
    Ok(out)
}

pub(crate) fn record_user_presence_conn(
    conn: &Connection,
    node_uuid: &str,
    user_id: &str,
    online: bool,
    ips: &[UserIPView],
) -> StoreResult<()> {
    let user_id = user_id.trim();
    if user_id.is_empty() {
        return Err(StoreError::invalid("user required"));
    }
    snapshot::user_on_node_conn(conn, user_id, node_uuid)?;
    let now_at = now();
    let owner_cleared: Option<DateTime<Utc>> = conn
        .query_row(
            "SELECT ips_cleared_at FROM nodemgt_node_users WHERE id = ?1",
            [user_id],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .ok_or_else(StoreError::not_found)
        .map(parse_db_time_opt)?;

    let mut keep = Vec::new();
    let mut held = HashSet::new();
    if online {
        for ip in ips {
            let addr = public_client_ip(&ip.ip);
            if addr.is_empty() {
                continue;
            }
            let seen = if is_zero_time(&ip.seen_at) {
                now_at
            } else {
                ip.seen_at
            };
            if let Some(cleared) = owner_cleared {
                if seen <= cleared {
                    continue;
                }
            }
            if !user_online(Some(seen), now_at) {
                continue;
            }
            let existing_id: Option<String> = conn
                .query_row(
                    "SELECT id FROM nodemgt_user_ips WHERE user_id = ?1 AND ip = ?2 AND node_uuid = ?3",
                    params![user_id, &addr, node_uuid],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(eid) = existing_id {
                conn.execute(
                    "UPDATE nodemgt_user_ips SET seen_at = ?1 WHERE id = ?2",
                    params![format_db_time(seen), &eid],
                )?;
            } else {
                conn.execute(
                    "INSERT INTO nodemgt_user_ips (id, user_id, ip, node_uuid, seen_at, created_at)
                     VALUES (?1,?2,?3,?4,?5,?6)",
                    params![
                        new_id(),
                        user_id,
                        &addr,
                        node_uuid,
                        format_db_time(seen),
                        format_db_time(now_at),
                    ],
                )?;
            }
            if held.insert(addr.clone()) {
                keep.push(addr);
            }
        }
    }
    // Delete IPs not in `keep` for this user (and node if non-empty)
    if keep.is_empty() {
        if node_uuid.is_empty() {
            conn.execute("DELETE FROM nodemgt_user_ips WHERE user_id = ?1", [user_id])?;
        } else {
            conn.execute(
                "DELETE FROM nodemgt_user_ips WHERE user_id = ?1 AND node_uuid = ?2",
                params![user_id, node_uuid],
            )?;
        }
    } else {
        let ph = placeholders(keep.len());
        let mut p: Vec<Box<dyn rusqlite::ToSql>> = vec![Box::new(user_id.to_string())];
        let sql = if node_uuid.is_empty() {
            for k in &keep {
                p.push(Box::new(k.clone()));
            }
            format!("DELETE FROM nodemgt_user_ips WHERE user_id = ?1 AND ip NOT IN ({ph})")
        } else {
            p.push(Box::new(node_uuid.to_string()));
            for k in &keep {
                p.push(Box::new(k.clone()));
            }
            format!(
                "DELETE FROM nodemgt_user_ips WHERE user_id = ?1 AND node_uuid = ?2 AND ip NOT IN ({ph})"
            )
        };
        let refs: Vec<&dyn rusqlite::ToSql> = p.iter().map(|b| b.as_ref()).collect();
        conn.execute(&sql, refs.as_slice())?;
    }
    let cutoff = format_db_time(now_at - ChronoDuration::seconds(PRESENCE_FRESH_SECS));
    conn.execute(
        "DELETE FROM nodemgt_user_ips WHERE user_id = ?1 AND seen_at < ?2",
        params![user_id, &cutoff],
    )?;
    if online {
        conn.execute(
            "UPDATE nodemgt_node_users SET last_seen_at = ?1 WHERE id = ?2",
            params![format_db_time(now_at), user_id],
        )?;
        return Ok(());
    }
    let remaining: i64 = conn.query_row(
        "SELECT COUNT(*) FROM nodemgt_user_ips WHERE user_id = ?1 AND seen_at >= ?2",
        params![user_id, &cutoff],
        |r| r.get(0),
    )?;
    if remaining > 0 {
        return Ok(());
    }
    let stale = format_db_time(now_at - ChronoDuration::seconds(PRESENCE_FRESH_SECS + 1));
    conn.execute(
        "UPDATE nodemgt_node_users SET last_seen_at = ?1 WHERE id = ?2",
        params![&stale, user_id],
    )?;
    Ok(())
}

pub(crate) fn clear_user_ips_conn(conn: &Connection, user_id: &str) -> StoreResult<()> {
    let user_id = user_id.trim();
    if user_id.is_empty() {
        return Err(StoreError::invalid("user required"));
    }
    conn.execute("DELETE FROM nodemgt_user_ips WHERE user_id = ?1", [user_id])?;
    conn.execute(
        "UPDATE nodemgt_node_users SET ips_cleared_at = ?1 WHERE id = ?2",
        params![format_db_time(now()), user_id],
    )?;
    Ok(())
}

// ---- Extra Links ----

fn row_to_extra_link(r: &rusqlite::Row<'_>) -> rusqlite::Result<UserExtraLink> {
    Ok(UserExtraLink {
        id: r.get(0)?,
        user_id: r.get(1)?,
        kind: r.get(2)?,
        value: r.get(3)?,
        remark: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        name_prefix: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
        enabled: r.get::<_, i64>(6)? != 0,
        expires_at: parse_db_time_opt(r.get(7)?),
        sort_index: r.get(8)?,
        last_fetch_at: parse_db_time_opt(r.get(9)?),
        last_fetch_error: r.get::<_, Option<String>>(10)?.unwrap_or_default(),
        created_at: parse_db_time(r.get(11)?),
    })
}

pub(crate) fn list_user_extra_links_conn(
    conn: &Connection,
    user_id: &str,
) -> StoreResult<Vec<UserExtraLink>> {
    let user_id = user_id.trim();
    if user_id.is_empty() {
        return Err(StoreError::invalid("user_id"));
    }
    let mut stmt = conn.prepare(
        "SELECT id, user_id, kind, value, remark, name_prefix, enabled, expires_at, sort_index, last_fetch_at, last_fetch_error, created_at
         FROM nodemgt_user_extra_links WHERE user_id = ?1 ORDER BY sort_index ASC, created_at ASC",
    )?;
    let mut rows = Vec::new();
    for item in stmt.query_map([user_id], row_to_extra_link)? {
        rows.push(item?);
    }
    Ok(rows)
}

pub(crate) fn replace_user_extra_links_conn(
    conn: &Connection,
    user_id: &str,
    rows: &[UserExtraLink],
) -> StoreResult<()> {
    let user_id = user_id.trim();
    if user_id.is_empty() {
        return Err(StoreError::invalid("user_id"));
    }
    let mut clean = Vec::with_capacity(rows.len());
    for (i, row) in rows.iter().enumerate() {
        let mut kind = row.kind.trim().to_ascii_lowercase();
        if kind.is_empty() {
            kind = EXTRA_LINK_KIND_LINK.to_string();
        }
        if kind != EXTRA_LINK_KIND_LINK && kind != EXTRA_LINK_KIND_SUBSCRIPTION {
            return Err(StoreError::invalid("extra link kind"));
        }
        let value = row.value.trim();
        if row.enabled && value.is_empty() {
            return Err(StoreError::invalid("extra link value"));
        }
        if value.is_empty() {
            continue;
        }
        if value.len() > 4096 {
            return Err(StoreError::invalid("extra link value too long"));
        }
        let id = if row.id.trim().is_empty() {
            new_id()
        } else {
            row.id.trim().to_string()
        };
        let created_at = if is_zero_time(&row.created_at) {
            now()
        } else {
            row.created_at
        };
        clean.push(UserExtraLink {
            id,
            user_id: user_id.to_string(),
            kind,
            value: value.to_string(),
            remark: row.remark.trim().to_string(),
            name_prefix: row.name_prefix.trim().to_string(),
            enabled: row.enabled,
            expires_at: row.expires_at,
            sort_index: i as i32,
            last_fetch_at: row.last_fetch_at,
            last_fetch_error: row.last_fetch_error.trim().to_string(),
            created_at,
        });
    }
    conn.execute("DELETE FROM nodemgt_user_extra_links WHERE user_id = ?1", [user_id])?;
    for item in clean {
        conn.execute(
            "INSERT INTO nodemgt_user_extra_links
                (id, user_id, kind, value, remark, name_prefix, enabled, expires_at,
                 sort_index, last_fetch_at, last_fetch_error, created_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            params![
                &item.id,
                &item.user_id,
                &item.kind,
                &item.value,
                &item.remark,
                &item.name_prefix,
                if item.enabled { 1 } else { 0 },
                fmt_opt_ts(item.expires_at),
                item.sort_index,
                fmt_opt_ts(item.last_fetch_at),
                &item.last_fetch_error,
                format_db_time(item.created_at),
            ],
        )?;
    }
    Ok(())
}

pub(crate) fn record_user_extra_link_fetch_conn(
    conn: &Connection,
    id: &str,
    err_msg: &str,
    mut at: DateTime<Utc>,
) -> StoreResult<()> {
    let id = id.trim();
    if id.is_empty() {
        return Err(StoreError::invalid("extra link id"));
    }
    if is_zero_time(&at) {
        at = now();
    }
    conn.execute(
        "UPDATE nodemgt_user_extra_links SET last_fetch_at = ?1, last_fetch_error = ?2 WHERE id = ?3",
        params![format_db_time(at), err_msg.trim(), id],
    )?;
    Ok(())
}

// ---- Credentials ----

fn protocol_secret(kind: &str, plain: &str) -> (String, String) {
    let kind = kind.trim().to_ascii_lowercase();
    let mut id = new_id();
    let mut secret = plain.trim().to_string();
    if kind.is_empty() || kind == "uuid" {
        if secret.is_empty() {
            secret = id.clone();
        } else {
            id = secret.clone();
        }
        return (secret, id);
    }
    if secret.is_empty() {
        secret = random_token(16);
    }
    (secret, id)
}

fn row_to_credential(r: &rusqlite::Row<'_>) -> rusqlite::Result<Credential> {
    Ok(Credential {
        id: r.get(0)?,
        user_id: r.get(1)?,
        kind: r.get(2)?,
        secret_hash: r.get(3)?,
        secret_hint: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        secret_material: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
        uuid: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
        enabled: r.get::<_, i64>(7)? != 0,
        expires_at: parse_db_time_opt(r.get(8)?),
        created_at: parse_db_time(r.get(9)?),
        updated_at: parse_db_time(r.get(10)?),
    })
}

pub(crate) fn issue_credential_conn(
    conn: &Connection,
    user_id: &str,
    kind: &str,
    plain: &str,
    expires: Option<DateTime<Utc>>,
) -> StoreResult<(Credential, String)> {
    let kind = if kind.is_empty() { "uuid" } else { kind };
    let (secret, proto_id) = protocol_secret(kind, plain);
    let (hash, hint) = hash_secret(&secret)?;
    let material = secretcrypt::encrypt(&secret).map_err(StoreError::internal)?;
    let ts = now();
    let row = Credential {
        id: new_id(),
        user_id: user_id.to_string(),
        kind: kind.to_string(),
        secret_hash: hash,
        secret_hint: hint,
        secret_material: material,
        uuid: proto_id,
        enabled: true,
        expires_at: expires,
        created_at: ts,
        updated_at: ts,
    };
    conn.execute(
        "INSERT INTO nodemgt_credentials
            (id, user_id, kind, secret_hash, secret_hint, secret_material, uuid, enabled, expires_at, created_at, updated_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        params![
            &row.id,
            &row.user_id,
            &row.kind,
            &row.secret_hash,
            &row.secret_hint,
            &row.secret_material,
            &row.uuid,
            1i64,
            fmt_opt_ts(row.expires_at),
            format_db_time(row.created_at),
            format_db_time(row.updated_at),
        ],
    )?;
    Ok((row, secret))
}

pub(crate) fn rotate_credential_conn(
    conn: &Connection,
    id: &str,
) -> StoreResult<(Credential, String)> {
    let mut row = get_credential_raw_conn(conn, id)?;
    let (secret, proto_id) = protocol_secret(&row.kind, "");
    let (hash, hint) = hash_secret(&secret)?;
    let material = secretcrypt::encrypt(&secret).map_err(StoreError::internal)?;
    row.secret_hash = hash;
    row.secret_hint = hint;
    row.secret_material = material;
    row.uuid = proto_id;
    row.updated_at = now();
    conn.execute(
        "UPDATE nodemgt_credentials
         SET secret_hash = ?1, secret_hint = ?2, secret_material = ?3, uuid = ?4, updated_at = ?5
         WHERE id = ?6",
        params![
            &row.secret_hash,
            &row.secret_hint,
            &row.secret_material,
            &row.uuid,
            format_db_time(row.updated_at),
            &row.id,
        ],
    )?;
    Ok((row, secret))
}

pub(crate) fn revoke_credential_conn(conn: &Connection, id: &str) -> StoreResult<()> {
    let n = conn.execute(
        "UPDATE nodemgt_credentials SET enabled = 0, updated_at = ?1 WHERE id = ?2",
        params![format_db_time(now()), id],
    )?;
    if n == 0 {
        return Err(StoreError::not_found());
    }
    Ok(())
}

fn get_credential_raw_conn(conn: &Connection, id: &str) -> StoreResult<Credential> {
    conn.query_row(
        "SELECT id, user_id, kind, secret_hash, secret_hint, secret_material, uuid, enabled, expires_at, created_at, updated_at
         FROM nodemgt_credentials WHERE id = ?1",
        [id],
        row_to_credential,
    )
    .optional()?
    .ok_or_else(StoreError::not_found)
}

pub(crate) fn get_credential_conn(conn: &Connection, id: &str) -> StoreResult<Credential> {
    let mut row = get_credential_raw_conn(conn, id)?;
    if let Ok(plain) = secretcrypt::decrypt(&row.secret_material) {
        row.secret_material = plain;
    }
    Ok(row)
}

pub(crate) fn list_credentials_conn(conn: &Connection, user_id: &str) -> StoreResult<Vec<Credential>> {
    let mut stmt = conn.prepare(
        "SELECT id, user_id, kind, secret_hash, secret_hint, secret_material, uuid, enabled, expires_at, created_at, updated_at
         FROM nodemgt_credentials WHERE user_id = ?1 ORDER BY created_at ASC",
    )?;
    let mut rows = Vec::new();
    for item in stmt.query_map([user_id], row_to_credential)? {
        let mut c = item?;
        if let Ok(plain) = secretcrypt::decrypt(&c.secret_material) {
            c.secret_material = plain;
        }
        rows.push(c);
    }
    Ok(rows)
}

// ---- Plans, Assignments, Ledger ----

fn row_to_plan(r: &rusqlite::Row<'_>) -> rusqlite::Result<Plan> {
    Ok(Plan {
        id: r.get(0)?,
        name: r.get(1)?,
        traffic_bytes: r.get(2)?,
        duration_days: r.get(3)?,
        rate_limit_bps: r.get(4)?,
        device_limit: r.get(5)?,
        shared_pool: r.get::<_, i64>(6)? != 0,
        created_at: parse_db_time(r.get(7)?),
        updated_at: parse_db_time(r.get(8)?),
    })
}

pub(crate) fn list_plans_conn(conn: &Connection) -> StoreResult<Vec<Plan>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, traffic_bytes, duration_days, rate_limit_bps, device_limit, shared_pool, created_at, updated_at
         FROM nodemgt_plans ORDER BY created_at ASC",
    )?;
    let mut rows = Vec::new();
    for item in stmt.query_map([], row_to_plan)? {
        rows.push(item?);
    }
    Ok(rows)
}

pub(crate) fn get_plan_conn(conn: &Connection, id: &str) -> StoreResult<Plan> {
    conn.query_row(
        "SELECT id, name, traffic_bytes, duration_days, rate_limit_bps, device_limit, shared_pool, created_at, updated_at
         FROM nodemgt_plans WHERE id = ?1",
        [id],
        row_to_plan,
    )
    .optional()?
    .ok_or_else(StoreError::not_found)
}

pub(crate) fn upsert_plan_conn(conn: &Connection, row: &mut Plan) -> StoreResult<()> {
    if row.name.trim().is_empty() {
        return Err(StoreError::invalid("name required"));
    }
    if row.id.is_empty() {
        row.id = new_id();
    }
    if row.duration_days <= 0 {
        row.duration_days = 30;
    }
    if row.device_limit < 0 {
        row.device_limit = 0;
    }
    keep_created_at_conn(conn, "nodemgt_plans", &row.id, &mut row.created_at);
    row.updated_at = now();
    if is_zero_time(&row.created_at) {
        row.created_at = row.updated_at;
    }
    conn.execute(
        "INSERT INTO nodemgt_plans
            (id, name, traffic_bytes, duration_days, rate_limit_bps, device_limit, shared_pool, created_at, updated_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)
         ON CONFLICT(id) DO UPDATE SET
            name=excluded.name, traffic_bytes=excluded.traffic_bytes, duration_days=excluded.duration_days,
            rate_limit_bps=excluded.rate_limit_bps, device_limit=excluded.device_limit,
            shared_pool=excluded.shared_pool, created_at=excluded.created_at, updated_at=excluded.updated_at",
        params![
            &row.id,
            &row.name,
            row.traffic_bytes,
            row.duration_days,
            row.rate_limit_bps,
            row.device_limit,
            if row.shared_pool { 1 } else { 0 },
            format_db_time(row.created_at),
            format_db_time(row.updated_at),
        ],
    )?;
    Ok(())
}

pub(crate) fn delete_plan_conn(conn: &Connection, id: &str) -> StoreResult<()> {
    conn.execute(
        "DELETE FROM nodemgt_subscription_template_bindings WHERE scope = 'plan' AND scope_id = ?1",
        [id],
    )?;
    let n = conn.execute("DELETE FROM nodemgt_plans WHERE id = ?1", [id])?;
    if n == 0 {
        return Err(StoreError::not_found());
    }
    Ok(())
}

fn row_to_assignment(r: &rusqlite::Row<'_>) -> rusqlite::Result<Assignment> {
    Ok(Assignment {
        id: r.get(0)?,
        user_id: r.get(1)?,
        plan_id: r.get(2)?,
        starts_at: parse_db_time(r.get(3)?),
        ends_at: parse_db_time_opt(r.get(4)?),
        traffic_bytes: r.get(5)?,
        rate_limit_bps: r.get(6)?,
        device_limit: r.get(7)?,
        operation_id: r.get::<_, Option<String>>(8)?.unwrap_or_default(),
        created_at: parse_db_time(r.get(9)?),
        updated_at: parse_db_time(r.get(10)?),
    })
}

pub(crate) fn find_assignment_by_op_conn(conn: &Connection, op_id: &str) -> StoreResult<Assignment> {
    conn.query_row(
        "SELECT id, user_id, plan_id, starts_at, ends_at, traffic_bytes, rate_limit_bps, device_limit, operation_id, created_at, updated_at
         FROM nodemgt_assignments WHERE operation_id = ?1",
        [op_id],
        row_to_assignment,
    )
    .optional()?
    .ok_or_else(StoreError::not_found)
}

pub(crate) fn list_assignments_conn(conn: &Connection, user_id: &str) -> StoreResult<Vec<Assignment>> {
    let mut rows = Vec::new();
    if user_id.is_empty() {
        let mut stmt = conn.prepare(
            "SELECT id, user_id, plan_id, starts_at, ends_at, traffic_bytes, rate_limit_bps, device_limit, operation_id, created_at, updated_at
             FROM nodemgt_assignments ORDER BY created_at DESC",
        )?;
        for item in stmt.query_map([], row_to_assignment)? {
            rows.push(item?);
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT id, user_id, plan_id, starts_at, ends_at, traffic_bytes, rate_limit_bps, device_limit, operation_id, created_at, updated_at
             FROM nodemgt_assignments WHERE user_id = ?1 ORDER BY created_at DESC",
        )?;
        for item in stmt.query_map([user_id], row_to_assignment)? {
            rows.push(item?);
        }
    }
    Ok(rows)
}

pub(crate) fn save_assignment_conn(conn: &Connection, row: &mut Assignment) -> StoreResult<()> {
    if row.id.is_empty() {
        row.id = new_id();
    }
    row.updated_at = now();
    if is_zero_time(&row.created_at) {
        row.created_at = row.updated_at;
    }
    conn.execute(
        "INSERT INTO nodemgt_assignments
            (id, user_id, plan_id, starts_at, ends_at, traffic_bytes, rate_limit_bps, device_limit, operation_id, created_at, updated_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)
         ON CONFLICT(id) DO UPDATE SET
            user_id=excluded.user_id, plan_id=excluded.plan_id, starts_at=excluded.starts_at,
            ends_at=excluded.ends_at, traffic_bytes=excluded.traffic_bytes,
            rate_limit_bps=excluded.rate_limit_bps, device_limit=excluded.device_limit,
            operation_id=excluded.operation_id, created_at=excluded.created_at, updated_at=excluded.updated_at",
        params![
            &row.id,
            &row.user_id,
            &row.plan_id,
            format_db_time(row.starts_at),
            fmt_opt_ts(row.ends_at),
            row.traffic_bytes,
            row.rate_limit_bps,
            row.device_limit,
            &row.operation_id,
            format_db_time(row.created_at),
            format_db_time(row.updated_at),
        ],
    )?;
    Ok(())
}

pub(crate) fn delete_assignments_conn(conn: &Connection, user_id: &str) -> StoreResult<()> {
    let user_id = user_id.trim();
    if user_id.is_empty() {
        return Err(StoreError::invalid(""));
    }
    conn.execute("DELETE FROM nodemgt_assignments WHERE user_id = ?1", [user_id])?;
    Ok(())
}

pub(crate) fn usage_batch_seen_conn(
    conn: &Connection,
    user_id: &str,
    op_id: &str,
) -> StoreResult<bool> {
    let user_id = user_id.trim();
    let op_id = op_id.trim();
    if user_id.is_empty() || op_id.is_empty() {
        return Err(StoreError::invalid(""));
    }
    let last_op: String = conn
        .query_row(
            "SELECT last_usage_op FROM nodemgt_node_users WHERE id = ?1",
            [user_id],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .ok_or_else(StoreError::not_found)?
        .unwrap_or_default();
    Ok(last_op == op_id)
}

pub(crate) fn add_ledger_conn(
    conn: &Connection,
    user_id: &str,
    reason: &str,
    op_id: &str,
    delta: i64,
) -> StoreResult<()> {
    let op = if op_id.is_empty() {
        new_id()
    } else {
        op_id.to_string()
    };
    let res = conn.execute(
        "INSERT INTO nodemgt_quota_ledger (id, user_id, delta, reason, op_id, created_at)
         VALUES (?1,?2,?3,?4,?5,?6)",
        params![new_id(), user_id, delta, reason, &op, format_db_time(now())],
    );
    match res {
        Ok(_) => Ok(()),
        Err(e) => {
            if e.to_string().to_ascii_lowercase().contains("unique") {
                Err(StoreError::conflict(""))
            } else {
                Err(StoreError::from(e))
            }
        }
    }
}

// ---- Subscriptions & Templates ----

fn row_to_subscription(r: &rusqlite::Row<'_>) -> rusqlite::Result<Subscription> {
    Ok(Subscription {
        id: r.get(0)?,
        user_id: r.get(1)?,
        token: r.get(2)?,
        token_hash: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        format: r.get(4)?,
        auto_detect: r.get::<_, i64>(5)? != 0,
        extra_urls: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
        enabled: r.get::<_, i64>(7)? != 0,
        created_at: parse_db_time(r.get(8)?),
        updated_at: parse_db_time(r.get(9)?),
    })
}

fn reveal_subscription(row: &mut Subscription) {
    if let Ok(plain) = secretcrypt::decrypt(&row.token) {
        row.token = plain;
    }
}

pub(crate) fn list_subscriptions_conn(conn: &Connection) -> StoreResult<Vec<Subscription>> {
    let mut stmt = conn.prepare(
        "SELECT id, user_id, token, token_hash, format, auto_detect, extra_urls, enabled, created_at, updated_at
         FROM nodemgt_subscriptions ORDER BY created_at ASC",
    )?;
    let mut rows = Vec::new();
    for item in stmt.query_map([], row_to_subscription)? {
        let mut s = item?;
        reveal_subscription(&mut s);
        rows.push(s);
    }
    Ok(rows)
}

pub(crate) fn get_subscription_conn(conn: &Connection, id: &str) -> StoreResult<Subscription> {
    let mut row = conn
        .query_row(
            "SELECT id, user_id, token, token_hash, format, auto_detect, extra_urls, enabled, created_at, updated_at
             FROM nodemgt_subscriptions WHERE id = ?1",
            [id],
            row_to_subscription,
        )
        .optional()?
        .ok_or_else(StoreError::not_found)?;
    reveal_subscription(&mut row);
    Ok(row)
}

pub(crate) fn get_subscription_by_user_conn(
    conn: &Connection,
    user_id: &str,
) -> StoreResult<Subscription> {
    let mut row = conn
        .query_row(
            "SELECT id, user_id, token, token_hash, format, auto_detect, extra_urls, enabled, created_at, updated_at
             FROM nodemgt_subscriptions WHERE user_id = ?1 LIMIT 1",
            [user_id],
            row_to_subscription,
        )
        .optional()?
        .ok_or_else(StoreError::not_found)?;
    reveal_subscription(&mut row);
    Ok(row)
}

pub(crate) fn hide_relay_subscriptions_conn(conn: &Connection) -> StoreResult<()> {
    let prefix = format!("{RELAY_USERNAME_PREFIX}%");
    conn.execute(
        "DELETE FROM nodemgt_subscriptions
         WHERE user_id IN (SELECT id FROM nodemgt_node_users WHERE kind = ?1 OR username LIKE ?2)",
        params![USER_KIND_RELAY, &prefix],
    )?;
    Ok(())
}

pub(crate) fn ensure_subscription_conn(
    conn: &Connection,
    user_id: &str,
) -> StoreResult<Subscription> {
    if user_id.is_empty() {
        return Err(StoreError::invalid("user required"));
    }
    let user = get_user_conn(conn, user_id)?;
    if is_relay_user(&user.kind, &user.username) {
        hide_relay_subscriptions_conn(conn)?;
        return Err(StoreError::invalid("relay user"));
    }
    match get_subscription_by_user_conn(conn, user_id) {
        Ok(row) => return Ok(row),
        Err(e) if e.is_not_found() => {}
        Err(e) => return Err(e),
    }
    let mut row = Subscription {
        user_id: user_id.to_string(),
        format: "xray".to_string(),
        enabled: true,
        ..Default::default()
    };
    upsert_subscription_conn(conn, &mut row)?;
    Ok(row)
}

pub(crate) fn get_subscription_by_token_conn(
    conn: &Connection,
    token: &str,
) -> StoreResult<Subscription> {
    let token = token.trim();
    if token.is_empty() {
        return Err(StoreError::not_found());
    }
    let hash = hash_token(token);
    let mut row = conn
        .query_row(
            "SELECT id, user_id, token, token_hash, format, auto_detect, extra_urls, enabled, created_at, updated_at
             FROM nodemgt_subscriptions WHERE enabled = 1 AND token_hash = ?1 LIMIT 1",
            [&hash],
            row_to_subscription,
        )
        .optional()?;
    if row.is_none() {
        row = conn
            .query_row(
                "SELECT id, user_id, token, token_hash, format, auto_detect, extra_urls, enabled, created_at, updated_at
                 FROM nodemgt_subscriptions WHERE enabled = 1 AND token = ?1 LIMIT 1",
                [token],
                row_to_subscription,
            )
            .optional()?;
    }
    let mut row = row.ok_or_else(StoreError::not_found)?;
    if row.token_hash.is_empty() {
        row.token_hash = hash.clone();
    }
    if !row.token.starts_with(secretcrypt::PREFIX) {
        if let Ok(enc) = secretcrypt::encrypt(token) {
            let _ = conn.execute(
                "UPDATE nodemgt_subscriptions SET token = ?1, token_hash = ?2 WHERE id = ?3",
                params![&enc, &hash, &row.id],
            );
            row.token = enc;
        }
    }
    reveal_subscription(&mut row);
    Ok(row)
}

pub(crate) fn upsert_subscription_conn(
    conn: &Connection,
    row: &mut Subscription,
) -> StoreResult<()> {
    if !row.id.is_empty() && row.token.is_empty() {
        let old = get_subscription_conn(conn, &row.id)?;
        row.token = old.token;
        row.created_at = old.created_at;
    }
    if row.id.is_empty() {
        row.id = new_id();
    }
    let mut plain = row.token.clone();
    if plain.starts_with(secretcrypt::PREFIX) {
        plain = secretcrypt::decrypt(&plain)
            .map_err(|e| StoreError::internal(format!("decrypt subscription token: {e}")))?;
    }
    if plain.is_empty() {
        plain = random_token(16);
    }
    let enc = secretcrypt::encrypt(&plain).map_err(StoreError::internal)?;
    row.token_hash = hash_token(&plain);
    if row.format.is_empty() {
        row.format = "xray".to_string();
    }
    keep_created_at_conn(conn, "nodemgt_subscriptions", &row.id, &mut row.created_at);
    row.updated_at = now();
    if is_zero_time(&row.created_at) {
        row.created_at = row.updated_at;
    }
    conn.execute(
        "INSERT INTO nodemgt_subscriptions
            (id, user_id, token, token_hash, format, auto_detect, extra_urls, enabled, created_at, updated_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
         ON CONFLICT(id) DO UPDATE SET
            user_id=excluded.user_id, token=excluded.token, token_hash=excluded.token_hash,
            format=excluded.format, auto_detect=excluded.auto_detect, extra_urls=excluded.extra_urls,
            enabled=excluded.enabled, created_at=excluded.created_at, updated_at=excluded.updated_at",
        params![
            &row.id,
            &row.user_id,
            &enc,
            &row.token_hash,
            &row.format,
            if row.auto_detect { 1 } else { 0 },
            &row.extra_urls,
            if row.enabled { 1 } else { 0 },
            format_db_time(row.created_at),
            format_db_time(row.updated_at),
        ],
    )?;
    row.token = plain;
    Ok(())
}

pub(crate) fn delete_subscription_conn(conn: &Connection, id: &str) -> StoreResult<()> {
    conn.execute(
        "DELETE FROM nodemgt_subscription_template_bindings WHERE scope = 'subscription' AND scope_id = ?1",
        [id],
    )?;
    let n = conn.execute("DELETE FROM nodemgt_subscriptions WHERE id = ?1", [id])?;
    if n == 0 {
        return Err(StoreError::not_found());
    }
    Ok(())
}

fn row_to_sub_template(r: &rusqlite::Row<'_>) -> rusqlite::Result<SubscriptionTemplate> {
    Ok(SubscriptionTemplate {
        id: r.get(0)?,
        name: r.get(1)?,
        kind: r.get(2)?,
        content: r.get(3)?,
        revision: r.get::<_, i64>(4)?.max(0) as u64,
        created_at: parse_db_time(r.get(5)?),
        updated_at: parse_db_time(r.get(6)?),
    })
}

pub(crate) fn list_subscription_templates_conn(
    conn: &Connection,
) -> StoreResult<Vec<SubscriptionTemplate>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, kind, content, revision, created_at, updated_at
         FROM nodemgt_subscription_templates ORDER BY name ASC, id ASC",
    )?;
    let mut rows = Vec::new();
    for item in stmt.query_map([], row_to_sub_template)? {
        rows.push(item?);
    }
    Ok(rows)
}

pub(crate) fn get_subscription_template_conn(
    conn: &Connection,
    id: &str,
) -> StoreResult<SubscriptionTemplate> {
    conn.query_row(
        "SELECT id, name, kind, content, revision, created_at, updated_at
         FROM nodemgt_subscription_templates WHERE id = ?1",
        [id],
        row_to_sub_template,
    )
    .optional()?
    .ok_or_else(StoreError::not_found)
}

pub(crate) fn upsert_subscription_template_conn(
    conn: &Connection,
    row: &mut SubscriptionTemplate,
) -> StoreResult<()> {
    if !matches!(row.kind.as_str(), "clash" | "loon" | "surge" | "sing-box") {
        return Err(StoreError::invalid("unsupported template kind"));
    }
    row.name = row.name.trim().to_string();
    if row.name.is_empty()
        || row.name.len() > 100
        || row.content.is_empty()
        || row.content.len() > 1024 * 1024
    {
        return Err(StoreError::invalid(
            "template name and content required (maximum 1 MiB)",
        ));
    }
    if row.id.is_empty() {
        row.id = new_id();
        row.revision = 1;
        let ts = now();
        row.created_at = ts;
        row.updated_at = ts;
        conn.execute(
            "INSERT INTO nodemgt_subscription_templates
                (id, name, kind, content, revision, created_at, updated_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![
                &row.id,
                &row.name,
                &row.kind,
                &row.content,
                row.revision as i64,
                format_db_time(row.created_at),
                format_db_time(row.updated_at),
            ],
        )?;
        return Ok(());
    }
    let old = get_subscription_template_conn(conn, &row.id)?;
    if old.kind != row.kind {
        return Err(StoreError::invalid(
            "create a new template to change its kind",
        ));
    }
    row.created_at = old.created_at;
    row.updated_at = now();
    row.revision = old.revision + 1;
    conn.execute(
        "UPDATE nodemgt_subscription_templates
         SET name = ?1, content = ?2, revision = revision + 1, updated_at = ?3
         WHERE id = ?4",
        params![&row.name, &row.content, format_db_time(row.updated_at), &row.id],
    )?;
    *row = get_subscription_template_conn(conn, &row.id)?;
    Ok(())
}

pub(crate) fn delete_subscription_template_conn(conn: &Connection, id: &str) -> StoreResult<()> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM nodemgt_subscription_template_bindings WHERE template_id = ?1",
        [id],
        |r| r.get(0),
    )?;
    if count > 0 {
        return Err(StoreError::conflict("remove template bindings first"));
    }
    let n = conn.execute(
        "DELETE FROM nodemgt_subscription_templates WHERE id = ?1",
        [id],
    )?;
    if n == 0 {
        return Err(StoreError::not_found());
    }
    Ok(())
}

pub(crate) fn list_subscription_template_bindings_conn(
    conn: &Connection,
) -> StoreResult<Vec<SubscriptionTemplateBinding>> {
    let mut stmt = conn.prepare(
        "SELECT id, scope, scope_id, client, template_id, updated_at
         FROM nodemgt_subscription_template_bindings ORDER BY scope ASC, scope_id ASC, client ASC",
    )?;
    let mut rows = Vec::new();
    for item in stmt.query_map([], |r| {
        Ok(SubscriptionTemplateBinding {
            id: r.get(0)?,
            scope: r.get(1)?,
            scope_id: r.get(2)?,
            client: r.get(3)?,
            template_id: r.get(4)?,
            updated_at: parse_db_time(r.get(5)?),
        })
    })? {
        rows.push(item?);
    }
    Ok(rows)
}

pub(crate) fn set_subscription_template_binding_conn(
    conn: &Connection,
    row: &mut SubscriptionTemplateBinding,
) -> StoreResult<()> {
    let expected_kind = template_kind_for_client(&row.client);
    if expected_kind.is_empty() {
        return Err(StoreError::invalid("unsupported template client"));
    }
    match row.scope.as_str() {
        "global" => {
            if !row.scope_id.is_empty() {
                return Err(StoreError::invalid("global scope_id must be empty"));
            }
        }
        "subscription" => {
            let _ = get_subscription_conn(conn, &row.scope_id)?;
        }
        "plan" => {
            let _ = get_plan_conn(conn, &row.scope_id)?;
        }
        _ => return Err(StoreError::invalid("invalid template binding scope")),
    }
    if row.template_id.is_empty() {
        conn.execute(
            "DELETE FROM nodemgt_subscription_template_bindings
             WHERE scope = ?1 AND scope_id = ?2 AND client = ?3",
            params![&row.scope, &row.scope_id, &row.client],
        )?;
        return Ok(());
    }
    let tpl = get_subscription_template_conn(conn, &row.template_id)?;
    if tpl.kind != expected_kind {
        return Err(StoreError::invalid("template kind does not match client"));
    }
    row.id = new_id();
    row.updated_at = now();
    conn.execute(
        "INSERT INTO nodemgt_subscription_template_bindings
            (id, scope, scope_id, client, template_id, updated_at)
         VALUES (?1,?2,?3,?4,?5,?6)
         ON CONFLICT(scope, scope_id, client) DO UPDATE SET
            template_id=excluded.template_id, updated_at=excluded.updated_at",
        params![
            &row.id,
            &row.scope,
            &row.scope_id,
            &row.client,
            &row.template_id,
            format_db_time(row.updated_at),
        ],
    )?;
    Ok(())
}

pub(crate) fn resolve_subscription_template_conn(
    conn: &Connection,
    row: &Subscription,
    client: &str,
) -> StoreResult<Option<SubscriptionTemplate>> {
    let mut scopes = vec![("subscription".to_string(), row.id.clone())];
    let asgs = list_assignments_conn(conn, &row.user_id)?;
    let at = now();
    for asg in asgs {
        if asg.starts_at > at || asg.ends_at.map(|e| e <= at).unwrap_or(false) {
            continue;
        }
        scopes.push(("plan".to_string(), asg.plan_id));
    }
    scopes.push(("global".to_string(), String::new()));
    for (scope, scope_id) in scopes {
        let tpl_id: Option<String> = conn
            .query_row(
                "SELECT template_id FROM nodemgt_subscription_template_bindings
                 WHERE scope = ?1 AND scope_id = ?2 AND client = ?3 LIMIT 1",
                params![&scope, &scope_id, client],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(tid) = tpl_id {
            return Ok(Some(get_subscription_template_conn(conn, &tid)?));
        }
    }
    Ok(None)
}

// ---- Root Certs & Node Certs ----

fn row_to_root_cert(r: &rusqlite::Row<'_>) -> rusqlite::Result<RootCertificate> {
    Ok(RootCertificate {
        id: r.get(0)?,
        domain: r.get(1)?,
        key_pem: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
        chain_pem: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        fingerprint: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        issuer: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
        not_after: parse_db_time_opt(r.get(6)?),
        auto_renew: r.get::<_, i64>(7)? != 0,
        status: r.get(8)?,
        last_error: r.get::<_, Option<String>>(9)?.unwrap_or_default(),
        created_at: parse_db_time(r.get(10)?),
        updated_at: parse_db_time(r.get(11)?),
    })
}

pub(crate) fn list_root_certs_conn(conn: &Connection) -> StoreResult<Vec<RootCertificate>> {
    let mut stmt = conn.prepare(
        "SELECT id, domain, key_pem, chain_pem, fingerprint, issuer, not_after, auto_renew, status, last_error, created_at, updated_at
         FROM nodemgt_root_certs ORDER BY created_at ASC",
    )?;
    let mut rows = Vec::new();
    for item in stmt.query_map([], row_to_root_cert)? {
        rows.push(item?);
    }
    Ok(rows)
}

pub(crate) fn get_root_cert_conn(conn: &Connection, id: &str) -> StoreResult<RootCertificate> {
    conn.query_row(
        "SELECT id, domain, key_pem, chain_pem, fingerprint, issuer, not_after, auto_renew, status, last_error, created_at, updated_at
         FROM nodemgt_root_certs WHERE id = ?1",
        [id],
        row_to_root_cert,
    )
    .optional()?
    .ok_or_else(StoreError::not_found)
}

pub(crate) fn get_root_cert_by_domain_conn(
    conn: &Connection,
    domain: &str,
) -> StoreResult<RootCertificate> {
    let d = domain.trim().to_ascii_lowercase();
    conn.query_row(
        "SELECT id, domain, key_pem, chain_pem, fingerprint, issuer, not_after, auto_renew, status, last_error, created_at, updated_at
         FROM nodemgt_root_certs WHERE domain = ?1",
        [&d],
        row_to_root_cert,
    )
    .optional()?
    .ok_or_else(StoreError::not_found)
}

pub(crate) fn upsert_root_cert_conn(
    conn: &Connection,
    row: &mut RootCertificate,
) -> StoreResult<()> {
    if row.id.is_empty() {
        row.id = new_id();
    }
    if row.status.is_empty() {
        row.status = CERT_PENDING.to_string();
    }
    keep_created_at_conn(conn, "nodemgt_root_certs", &row.id, &mut row.created_at);
    row.updated_at = now();
    if is_zero_time(&row.created_at) {
        row.created_at = row.updated_at;
        row.auto_renew = true;
    }
    conn.execute(
        "INSERT INTO nodemgt_root_certs
            (id, domain, key_pem, chain_pem, fingerprint, issuer, not_after, auto_renew, status, last_error, created_at, updated_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)
         ON CONFLICT(id) DO UPDATE SET
            domain=excluded.domain, key_pem=excluded.key_pem, chain_pem=excluded.chain_pem,
            fingerprint=excluded.fingerprint, issuer=excluded.issuer, not_after=excluded.not_after,
            auto_renew=excluded.auto_renew, status=excluded.status, last_error=excluded.last_error,
            created_at=excluded.created_at, updated_at=excluded.updated_at",
        params![
            &row.id,
            &row.domain,
            &row.key_pem,
            &row.chain_pem,
            &row.fingerprint,
            &row.issuer,
            fmt_opt_ts(row.not_after),
            if row.auto_renew { 1 } else { 0 },
            &row.status,
            &row.last_error,
            format_db_time(row.created_at),
            format_db_time(row.updated_at),
        ],
    )?;
    Ok(())
}

pub(crate) fn delete_root_cert_conn(conn: &Connection, id: &str) -> StoreResult<()> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM nodemgt_certs WHERE root_cert_id = ?1",
        [id],
        |r| r.get(0),
    )?;
    if n > 0 {
        return Err(StoreError::conflict("root certificate is in use"));
    }
    let del = conn.execute("DELETE FROM nodemgt_root_certs WHERE id = ?1", [id])?;
    if del == 0 {
        return Err(StoreError::not_found());
    }
    Ok(())
}

fn row_to_cert(r: &rusqlite::Row<'_>) -> rusqlite::Result<Certificate> {
    Ok(Certificate {
        id: r.get(0)?,
        node_uuid: r.get(1)?,
        domain: r.get(2)?,
        root_cert_id: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        share_domain: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        cover_wildcard: r.get::<_, i64>(5)? != 0,
        source: r.get(6)?,
        issuer: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
        fingerprint: r.get::<_, Option<String>>(8)?.unwrap_or_default(),
        not_after: parse_db_time_opt(r.get(9)?),
        auto_renew: r.get::<_, i64>(10)? != 0,
        cert_path: r.get::<_, Option<String>>(11)?.unwrap_or_default(),
        key_path: r.get::<_, Option<String>>(12)?.unwrap_or_default(),
        chain_pem: r.get::<_, Option<String>>(13)?.unwrap_or_default(),
        status: r.get(14)?,
        last_error: r.get::<_, Option<String>>(15)?.unwrap_or_default(),
        created_at: parse_db_time(r.get(16)?),
        updated_at: parse_db_time(r.get(17)?),
    })
}

const CERT_COLS: &str =
    "id, node_uuid, domain, root_cert_id, share_domain, cover_wildcard, source, issuer,
     fingerprint, not_after, auto_renew, cert_path, key_path, chain_pem, status, last_error, created_at, updated_at";

pub(crate) fn list_certs_by_root_conn(
    conn: &Connection,
    root_id: &str,
) -> StoreResult<Vec<Certificate>> {
    let sql = format!("SELECT {CERT_COLS} FROM nodemgt_certs WHERE root_cert_id = ?1 ORDER BY created_at ASC");
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = Vec::new();
    for item in stmt.query_map([root_id], row_to_cert)? {
        rows.push(item?);
    }
    Ok(rows)
}

pub(crate) fn list_certs_conn(conn: &Connection, node_uuid: &str) -> StoreResult<Vec<Certificate>> {
    let mut rows = Vec::new();
    if node_uuid.is_empty() {
        let sql = format!("SELECT {CERT_COLS} FROM nodemgt_certs ORDER BY created_at ASC");
        let mut stmt = conn.prepare(&sql)?;
        for item in stmt.query_map([], row_to_cert)? {
            rows.push(item?);
        }
    } else {
        let sql = format!("SELECT {CERT_COLS} FROM nodemgt_certs WHERE node_uuid = ?1 ORDER BY created_at ASC");
        let mut stmt = conn.prepare(&sql)?;
        for item in stmt.query_map([node_uuid], row_to_cert)? {
            rows.push(item?);
        }
    }
    Ok(rows)
}

pub(crate) fn get_cert_conn(conn: &Connection, id: &str) -> StoreResult<Certificate> {
    let sql = format!("SELECT {CERT_COLS} FROM nodemgt_certs WHERE id = ?1");
    conn.query_row(&sql, [id], row_to_cert)
        .optional()?
        .ok_or_else(StoreError::not_found)
}

pub(crate) fn upsert_cert_conn(conn: &Connection, row: &mut Certificate) -> StoreResult<()> {
    if row.id.is_empty() {
        row.id = new_id();
    }
    if row.status.is_empty() {
        row.status = CERT_PENDING.to_string();
    }
    if row.source.is_empty() {
        row.source = if !row.cert_path.trim().is_empty() {
            CERT_SOURCE_FILE.to_string()
        } else {
            CERT_SOURCE_ACME.to_string()
        };
    }
    if row.issuer.is_empty() && row.source != CERT_SOURCE_FILE {
        row.issuer = "Let's Encrypt".to_string();
    }
    keep_created_at_conn(conn, "nodemgt_certs", &row.id, &mut row.created_at);
    row.updated_at = now();
    if is_zero_time(&row.created_at) {
        row.created_at = row.updated_at;
        row.auto_renew = true;
    }
    conn.execute(
        "INSERT INTO nodemgt_certs
            (id, node_uuid, domain, root_cert_id, share_domain, cover_wildcard, source, issuer,
             fingerprint, not_after, auto_renew, cert_path, key_path, chain_pem, status, last_error, created_at, updated_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)
         ON CONFLICT(id) DO UPDATE SET
            node_uuid=excluded.node_uuid, domain=excluded.domain, root_cert_id=excluded.root_cert_id,
            share_domain=excluded.share_domain, cover_wildcard=excluded.cover_wildcard,
            source=excluded.source, issuer=excluded.issuer, fingerprint=excluded.fingerprint,
            not_after=excluded.not_after, auto_renew=excluded.auto_renew,
            cert_path=excluded.cert_path, key_path=excluded.key_path, chain_pem=excluded.chain_pem,
            status=excluded.status, last_error=excluded.last_error,
            created_at=excluded.created_at, updated_at=excluded.updated_at",
        params![
            &row.id,
            &row.node_uuid,
            &row.domain,
            &row.root_cert_id,
            &row.share_domain,
            if row.cover_wildcard { 1 } else { 0 },
            &row.source,
            &row.issuer,
            &row.fingerprint,
            fmt_opt_ts(row.not_after),
            if row.auto_renew { 1 } else { 0 },
            &row.cert_path,
            &row.key_path,
            &row.chain_pem,
            &row.status,
            &row.last_error,
            format_db_time(row.created_at),
            format_db_time(row.updated_at),
        ],
    )?;
    Ok(())
}

pub(crate) fn delete_cert_conn(conn: &Connection, id: &str) -> StoreResult<()> {
    let mut stmt = conn.prepare("SELECT settings_json FROM nodemgt_inbounds")?;
    let mut used = false;
    let rows = stmt.query_map([], |r| r.get::<_, Option<String>>(0))?;
    for item in rows {
        let raw = item?.unwrap_or_default();
        if inboundcfg::parse(&raw).cert_id == id {
            used = true;
            break;
        }
    }
    if used {
        return Err(StoreError::conflict("certificate is in use"));
    }
    let n = conn.execute("DELETE FROM nodemgt_certs WHERE id = ?1", [id])?;
    if n == 0 {
        return Err(StoreError::not_found());
    }
    Ok(())
}

// ---- Control Commands ----

fn row_to_command(r: &rusqlite::Row<'_>) -> rusqlite::Result<ControlCommand> {
    Ok(ControlCommand {
        id: r.get(0)?,
        operation_id: r.get(1)?,
        node_uuid: r.get(2)?,
        kind: r.get(3)?,
        payload_json: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        status: r.get(5)?,
        attempts: r.get(6)?,
        last_error: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
        acked_at: parse_db_time_opt(r.get(8)?),
        created_at: parse_db_time(r.get(9)?),
        updated_at: parse_db_time(r.get(10)?),
    })
}

const CMD_COLS: &str =
    "id, operation_id, node_uuid, kind, payload_json, status, attempts, last_error, acked_at, created_at, updated_at";

pub(crate) fn enqueue_command_conn(conn: &Connection, cmd: &mut ControlCommand) -> StoreResult<()> {
    if cmd.id.is_empty() {
        cmd.id = new_id();
    }
    if cmd.operation_id.is_empty() {
        cmd.operation_id = new_id();
    }
    if cmd.status.is_empty() {
        cmd.status = CMD_PENDING.to_string();
    }
    cmd.updated_at = now();
    if is_zero_time(&cmd.created_at) {
        cmd.created_at = cmd.updated_at;
    }
    let exists: Option<String> = conn
        .query_row(
            "SELECT id FROM nodemgt_control_commands WHERE operation_id = ?1",
            [&cmd.operation_id],
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_some() {
        return Ok(());
    }
    if matches!(cmd.kind.as_str(), "applyConfig" | "syncQuota" | "applyCert") {
        cmd.payload_json = secretcrypt::encrypt(&cmd.payload_json).map_err(StoreError::internal)?;
    }
    if cmd.kind == "applyConfig" && !cmd.node_uuid.is_empty() {
        conn.execute(
            "UPDATE nodemgt_control_commands
             SET status = ?1, payload_json = '', updated_at = ?2
             WHERE node_uuid = ?3 AND kind IN ('applyConfig', 'syncQuota') AND status IN (?4, ?5)",
            params![
                CMD_SUPERSEDED,
                format_db_time(now()),
                &cmd.node_uuid,
                CMD_PENDING,
                CMD_SENT,
            ],
        )?;
    }
    conn.execute(
        "INSERT INTO nodemgt_control_commands
            (id, operation_id, node_uuid, kind, payload_json, status, attempts, last_error, acked_at, created_at, updated_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        params![
            &cmd.id,
            &cmd.operation_id,
            &cmd.node_uuid,
            &cmd.kind,
            &cmd.payload_json,
            &cmd.status,
            cmd.attempts,
            &cmd.last_error,
            fmt_opt_ts(cmd.acked_at),
            format_db_time(cmd.created_at),
            format_db_time(cmd.updated_at),
        ],
    )?;
    Ok(())
}

pub(crate) fn pending_commands_conn(
    conn: &Connection,
    node_uuid: &str,
) -> StoreResult<Vec<ControlCommand>> {
    let mut rows = Vec::new();
    if node_uuid.is_empty() {
        let sql = format!(
            "SELECT {CMD_COLS} FROM nodemgt_control_commands WHERE status = ?1 ORDER BY created_at ASC"
        );
        let mut stmt = conn.prepare(&sql)?;
        for item in stmt.query_map([CMD_PENDING], row_to_command)? {
            rows.push(item?);
        }
    } else {
        let sql = format!(
            "SELECT {CMD_COLS} FROM nodemgt_control_commands WHERE status = ?1 AND node_uuid = ?2 ORDER BY created_at ASC"
        );
        let mut stmt = conn.prepare(&sql)?;
        for item in stmt.query_map(params![CMD_PENDING, node_uuid], row_to_command)? {
            rows.push(item?);
        }
    }
    Ok(rows)
}

pub(crate) fn due_commands_conn(
    conn: &Connection,
    node_uuid: &str,
    stale_sent: ChronoDuration,
) -> StoreResult<Vec<ControlCommand>> {
    let cutoff = format_db_time(now() - stale_sent);
    let mut rows = Vec::new();
    if node_uuid.is_empty() {
        let sql = format!(
            "SELECT {CMD_COLS} FROM nodemgt_control_commands
             WHERE (status = ?1 OR (status = ?2 AND updated_at <= ?3)) AND status <> ?4
             ORDER BY created_at ASC"
        );
        let mut stmt = conn.prepare(&sql)?;
        for item in stmt.query_map(
            params![CMD_PENDING, CMD_SENT, &cutoff, CMD_SUPERSEDED],
            row_to_command,
        )? {
            rows.push(item?);
        }
    } else {
        let sql = format!(
            "SELECT {CMD_COLS} FROM nodemgt_control_commands
             WHERE (status = ?1 OR (status = ?2 AND updated_at <= ?3)) AND status <> ?4 AND node_uuid = ?5
             ORDER BY created_at ASC"
        );
        let mut stmt = conn.prepare(&sql)?;
        for item in stmt.query_map(
            params![CMD_PENDING, CMD_SENT, &cutoff, CMD_SUPERSEDED, node_uuid],
            row_to_command,
        )? {
            rows.push(item?);
        }
    }
    Ok(rows)
}

pub(crate) fn mark_command_sent_conn(conn: &Connection, operation_id: &str) -> StoreResult<()> {
    let operation_id = operation_id.trim();
    if operation_id.is_empty() {
        return Ok(());
    }
    conn.execute(
        "UPDATE nodemgt_control_commands SET status = ?1, updated_at = ?2
         WHERE operation_id = ?3 AND status = ?4",
        params![CMD_SENT, format_db_time(now()), operation_id, CMD_PENDING],
    )?;
    Ok(())
}

pub(crate) fn latest_commands_conn(conn: &Connection) -> StoreResult<Vec<ControlCommand>> {
    let mut stmt = conn.prepare(
        "SELECT id, operation_id, node_uuid, kind, '', status, attempts, last_error, acked_at, created_at, updated_at
         FROM nodemgt_control_commands
         WHERE id IN (
             SELECT id FROM (
                 SELECT id, ROW_NUMBER() OVER (PARTITION BY node_uuid ORDER BY created_at DESC, rowid DESC) AS rn
                 FROM nodemgt_control_commands
             ) WHERE rn = 1
         )
         ORDER BY created_at DESC, rowid DESC",
    )?;
    let mut rows = Vec::new();
    for item in stmt.query_map([], row_to_command)? {
        rows.push(item?);
    }
    Ok(rows)
}

pub(crate) fn latest_command_for_node_conn(
    conn: &Connection,
    node_uuid: &str,
) -> StoreResult<ControlCommand> {
    let node_uuid = node_uuid.trim();
    if node_uuid.is_empty() {
        return Err(StoreError::not_found());
    }
    conn.query_row(
        "SELECT id, operation_id, node_uuid, kind, '', status, attempts, last_error, acked_at, created_at, updated_at
         FROM nodemgt_control_commands WHERE node_uuid = ?1 ORDER BY created_at DESC, rowid DESC LIMIT 1",
        [node_uuid],
        row_to_command,
    )
    .optional()?
    .ok_or_else(StoreError::not_found)
}

pub(crate) fn get_command_conn(conn: &Connection, operation_id: &str) -> StoreResult<ControlCommand> {
    let sql = format!("SELECT {CMD_COLS} FROM nodemgt_control_commands WHERE operation_id = ?1");
    conn.query_row(&sql, [operation_id], row_to_command)
        .optional()?
        .ok_or_else(StoreError::not_found)
}

pub(crate) fn ack_command_conn(
    conn: &Connection,
    operation_id: &str,
    status: &str,
    last_err: &str,
) -> StoreResult<()> {
    let st = if status.is_empty() { CMD_APPLIED } else { status };
    let ts = format_db_time(now());
    let clear_payload = matches!(st, CMD_APPLIED | CMD_FAILED | CMD_SUPERSEDED);
    let n = if st == CMD_APPLIED {
        conn.execute(
            "UPDATE nodemgt_control_commands
             SET status = ?1, last_error = ?2, updated_at = ?3, acked_at = ?4, payload_json = ''
             WHERE operation_id = ?5",
            params![st, last_err, &ts, &ts, operation_id],
        )?
    } else if clear_payload {
        conn.execute(
            "UPDATE nodemgt_control_commands
             SET status = ?1, last_error = ?2, updated_at = ?3, payload_json = ''
             WHERE operation_id = ?4",
            params![st, last_err, &ts, operation_id],
        )?
    } else {
        conn.execute(
            "UPDATE nodemgt_control_commands
             SET status = ?1, last_error = ?2, updated_at = ?3
             WHERE operation_id = ?4",
            params![st, last_err, &ts, operation_id],
        )?
    };
    if n == 0 {
        return Err(StoreError::not_found());
    }
    Ok(())
}

// ---- Settings & Node Profiles ----

pub(crate) fn get_setting_conn(conn: &Connection, key: &str) -> StoreResult<String> {
    let val: String = conn
        .query_row(
            "SELECT value FROM nodemgt_settings WHERE key = ?1",
            [key],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .ok_or_else(StoreError::not_found)?
        .unwrap_or_default();
    if key == "cf_api_token" {
        if val.trim().is_empty() {
            return Ok(String::new());
        }
        return secretcrypt::decrypt(&val).map_err(StoreError::internal);
    }
    Ok(val)
}

pub(crate) fn get_settings_batch_conn(
    conn: &Connection,
    keys: &[&str],
) -> StoreResult<HashMap<String, String>> {
    let mut out = HashMap::new();
    if keys.is_empty() {
        return Ok(out);
    }
    let ph = placeholders(keys.len());
    let p: Vec<&dyn rusqlite::ToSql> = keys.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
    let sql = format!("SELECT key, value FROM nodemgt_settings WHERE key IN ({ph})");
    let mut stmt = conn.prepare(&sql)?;
    for item in stmt.query_map(p.as_slice(), |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Option<String>>(1)?.unwrap_or_default(),
        ))
    })? {
        let (k, v) = item?;
        out.insert(k, v);
    }
    Ok(out)
}

pub(crate) fn set_setting_conn(conn: &Connection, key: &str, value: &str) -> StoreResult<()> {
    let stored = if key == "cf_api_token" && !value.is_empty() {
        secretcrypt::encrypt(value).map_err(StoreError::internal)?
    } else {
        value.to_string()
    };
    conn.execute(
        "INSERT INTO nodemgt_settings (key, value, updated_at) VALUES (?1,?2,?3)
         ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
        params![key, &stored, format_db_time(now())],
    )?;
    Ok(())
}

pub(crate) fn delete_setting_conn(conn: &Connection, key: &str) -> StoreResult<()> {
    conn.execute("DELETE FROM nodemgt_settings WHERE key = ?1", [key])?;
    Ok(())
}

pub(crate) fn get_node_profile_conn(conn: &Connection, node_uuid: &str) -> StoreResult<NodeProfile> {
    let node_uuid = node_uuid.trim();
    if node_uuid.is_empty() {
        return Err(StoreError::not_found());
    }
    conn.query_row(
        "SELECT node_uuid, dial_stack, updated_at FROM nodemgt_node_profiles WHERE node_uuid = ?1",
        [node_uuid],
        |r| {
            Ok(NodeProfile {
                node_uuid: r.get(0)?,
                dial_stack: r.get(1)?,
                updated_at: parse_db_time(r.get(2)?),
            })
        },
    )
    .optional()?
    .ok_or_else(StoreError::not_found)
}

pub(crate) fn node_dial_stack_conn(conn: &Connection, node_uuid: &str) -> String {
    get_node_profile_conn(conn, node_uuid)
        .map(|p| normalize_dial_stack(&p.dial_stack).to_string())
        .unwrap_or_else(|_| DIAL_STACK_DUAL.to_string())
}

pub(crate) fn list_node_profiles_conn(conn: &Connection) -> StoreResult<Vec<NodeProfile>> {
    let mut stmt = conn.prepare(
        "SELECT node_uuid, dial_stack, updated_at FROM nodemgt_node_profiles ORDER BY node_uuid ASC",
    )?;
    let mut rows = Vec::new();
    for item in stmt.query_map([], |r| {
        Ok(NodeProfile {
            node_uuid: r.get(0)?,
            dial_stack: r.get(1)?,
            updated_at: parse_db_time(r.get(2)?),
        })
    })? {
        rows.push(item?);
    }
    Ok(rows)
}

pub(crate) fn upsert_node_profile_conn(
    conn: &Connection,
    node_uuid: &str,
    dial_stack: &str,
) -> StoreResult<NodeProfile> {
    let node_uuid = node_uuid.trim();
    if node_uuid.is_empty() {
        return Err(StoreError::not_found());
    }
    let row = NodeProfile {
        node_uuid: node_uuid.to_string(),
        dial_stack: normalize_dial_stack(dial_stack).to_string(),
        updated_at: now(),
    };
    conn.execute(
        "INSERT INTO nodemgt_node_profiles (node_uuid, dial_stack, updated_at) VALUES (?1,?2,?3)
         ON CONFLICT(node_uuid) DO UPDATE SET dial_stack=excluded.dial_stack, updated_at=excluded.updated_at",
        params![&row.node_uuid, &row.dial_stack, format_db_time(row.updated_at)],
    )?;
    Ok(row)
}

// ---- Startup housekeeping, Cleanup & Delete Node ----

fn backfill_cert_auto_renew_conn(conn: &Connection) -> StoreResult<()> {
    if let Ok(v) = get_setting_conn(conn, "cert_auto_renew_backfill") {
        if v == "1" {
            return Ok(());
        }
    }
    conn.execute("UPDATE nodemgt_certs SET auto_renew = 1", [])?;
    conn.execute("UPDATE nodemgt_root_certs SET auto_renew = 1", [])?;
    set_setting_conn(conn, "cert_auto_renew_backfill", "1")
}

fn prune_orphan_grants_conn(conn: &Connection) -> StoreResult<()> {
    conn.execute(
        "DELETE FROM nodemgt_grants WHERE inbound_id NOT IN (SELECT id FROM nodemgt_inbounds)",
        [],
    )?;
    Ok(())
}

fn migrate_audit_events_to_logs_conn(conn: &Connection) -> StoreResult<()> {
    let mut stmt = conn.prepare(
        "SELECT actor, action, target, detail, created_at FROM nodemgt_audit_events ORDER BY created_at ASC",
    )?;
    let rows: Vec<(String, String, String, String, DateTime<Utc>)> = stmt
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                parse_db_time(r.get(4)?),
            ))
        })?
        .filter_map(Result::ok)
        .collect();
    if rows.is_empty() {
        return Ok(());
    }
    for (actor, action, target, detail, created_at) in rows {
        let (key, p) = nodemgt_audit_payload(&action, &target, &detail);
        let msg = nodemgt_log_message(key, &p);
        conn.execute(
            "INSERT INTO logs (ip, uuid, message, msg_type, time) VALUES ('', ?1, ?2, 'nodemgt', ?3)",
            params![actor.trim(), &msg, format_db_time(created_at)],
        )?;
    }
    conn.execute("DELETE FROM nodemgt_audit_events", [])?;
    Ok(())
}

pub(crate) fn cleanup_expired_conn(conn: &Connection, at: DateTime<Utc>) -> StoreResult<()> {
    // 1. Delete legacy 'usage' ledger rows in batches
    loop {
        let deleted = conn.execute(
            "DELETE FROM nodemgt_quota_ledger
             WHERE id IN (SELECT id FROM nodemgt_quota_ledger WHERE reason = ?1 LIMIT ?2)",
            params![LEDGER_REASON_USAGE, RETENTION_CLEANUP_BATCH],
        )?;
        if deleted == 0 {
            break;
        }
    }
    // 2. Delete expired 'usage_dedup' rows (> 24h)
    let dedup_cutoff = format_db_time(at - ChronoDuration::hours(USAGE_DEDUP_RETENTION_HOURS));
    loop {
        let deleted = conn.execute(
            "DELETE FROM nodemgt_quota_ledger
             WHERE id IN (SELECT id FROM nodemgt_quota_ledger WHERE reason = ?1 AND created_at < ?2 LIMIT ?3)",
            params![LEDGER_REASON_USAGE_DEDUP, &dedup_cutoff, RETENTION_CLEANUP_BATCH],
        )?;
        if deleted == 0 {
            break;
        }
    }
    // 3. Clear payloads on finished commands and delete older than 7d
    conn.execute(
        "UPDATE nodemgt_control_commands SET payload_json = ''
         WHERE status IN (?1, ?2, ?3) AND payload_json <> ''",
        params![CMD_APPLIED, CMD_FAILED, CMD_SUPERSEDED],
    )?;
    let cmd_cutoff = format_db_time(at - ChronoDuration::days(FINISHED_COMMAND_RETENTION_DAYS));
    loop {
        let deleted = conn.execute(
            "DELETE FROM nodemgt_control_commands
             WHERE id IN (
                 SELECT id FROM nodemgt_control_commands
                 WHERE status IN (?1, ?2, ?3) AND updated_at < ?4 LIMIT ?5
             )",
            params![
                CMD_APPLIED,
                CMD_FAILED,
                CMD_SUPERSEDED,
                &cmd_cutoff,
                RETENTION_CLEANUP_BATCH
            ],
        )?;
        if deleted == 0 {
            break;
        }
    }
    Ok(())
}

/// Atomically deletes all nodemgt rows belonging to a removed client node (1:1 delete_node.go).
/// Safe to invoke directly inside `clients::delete_client_db`'s SQLite transaction.
pub fn delete_node_conn(conn: &Connection, node_uuid: &str) -> StoreResult<()> {
    let node_uuid = node_uuid.trim();
    if node_uuid.is_empty() {
        return Ok(());
    }
    let inbound_ids: Vec<String> = {
        let mut stmt = conn.prepare("SELECT id FROM nodemgt_inbounds WHERE node_uuid = ?1")?;
        let rows = stmt
            .query_map([node_uuid], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };
    let home_user_ids: Vec<String> = {
        let mut stmt = conn.prepare("SELECT id FROM nodemgt_node_users WHERE node_uuid = ?1")?;
        let rows = stmt
            .query_map([node_uuid], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };

    let (keep, retarget) = users_granted_elsewhere_conn(conn, &home_user_ids, &inbound_ids)?;

    for iid in &inbound_ids {
        let _ = chain::detach_inbound_chains_conn(conn, iid)?;
    }
    for chunk in inbound_ids.chunks(SQLITE_CHUNK_SIZE) {
        let ph = placeholders(chunk.len());
        let p: Vec<&dyn rusqlite::ToSql> = chunk.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
        let sql = format!("DELETE FROM nodemgt_grants WHERE inbound_id IN ({ph})");
        conn.execute(&sql, p.as_slice())?;
    }

    let drop_users: Vec<String> = home_user_ids
        .into_iter()
        .filter(|id| !keep.contains(id))
        .collect();
    for chunk in drop_users.chunks(SQLITE_CHUNK_SIZE) {
        let ph = placeholders(chunk.len());
        let p: Vec<&dyn rusqlite::ToSql> = chunk.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
        for tbl in [
            "nodemgt_credentials",
            "nodemgt_assignments",
            "nodemgt_quota_ledger",
            "nodemgt_user_extra_links",
            "nodemgt_grants",
            "nodemgt_user_ips",
        ] {
            let sql = format!("DELETE FROM {tbl} WHERE user_id IN ({ph})");
            conn.execute(&sql, p.as_slice())?;
        }
        let sql = format!(
            "DELETE FROM nodemgt_subscription_template_bindings
             WHERE scope = 'subscription'
               AND scope_id IN (SELECT id FROM nodemgt_subscriptions WHERE user_id IN ({ph}))"
        );
        conn.execute(&sql, p.as_slice())?;
        let sql = format!("DELETE FROM nodemgt_subscriptions WHERE user_id IN ({ph})");
        conn.execute(&sql, p.as_slice())?;
        let sql = format!("DELETE FROM nodemgt_node_users WHERE id IN ({ph})");
        conn.execute(&sql, p.as_slice())?;
    }

    for (uid, next_node) in retarget {
        conn.execute(
            "UPDATE nodemgt_node_users SET node_uuid = ?1 WHERE id = ?2",
            params![&next_node, &uid],
        )?;
    }

    for tbl in [
        "nodemgt_user_ips",
        "nodemgt_inbounds",
        "nodemgt_outbounds",
        "nodemgt_routes",
        "nodemgt_certs",
        "nodemgt_node_profiles",
        "nodemgt_control_commands",
    ] {
        let sql = format!("DELETE FROM {tbl} WHERE node_uuid = ?1");
        conn.execute(&sql, [node_uuid])?;
    }
    Ok(())
}

pub(crate) fn purge_missing_nodes_conn(conn: &Connection) -> StoreResult<()> {
    let live: HashSet<String> = {
        let mut stmt = conn.prepare("SELECT uuid FROM clients")?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .filter_map(Result::ok)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        rows
    };
    let mut seen: HashSet<String> = HashSet::new();
    for tbl in [
        "nodemgt_inbounds",
        "nodemgt_outbounds",
        "nodemgt_routes",
        "nodemgt_node_users",
        "nodemgt_certs",
        "nodemgt_control_commands",
        "nodemgt_node_profiles",
        "nodemgt_user_ips",
    ] {
        let sql = format!("SELECT DISTINCT node_uuid FROM {tbl}");
        let mut stmt = conn.prepare(&sql)?;
        for id in stmt.query_map([], |r| r.get::<_, String>(0))?.flatten() {
            let t = id.trim().to_string();
            if !t.is_empty() {
                seen.insert(t);
            }
        }
    }
    for id in seen {
        if !live.contains(&id) {
            delete_node_conn(conn, &id)?;
        }
    }
    Ok(())
}

fn users_granted_elsewhere_conn(
    conn: &Connection,
    home_user_ids: &[String],
    dropping_inbound_ids: &[String],
) -> StoreResult<(HashSet<String>, HashMap<String, String>)> {
    let mut keep = HashSet::new();
    let mut retarget = HashMap::new();
    if home_user_ids.is_empty() {
        return Ok((keep, retarget));
    }
    let drop_set: HashSet<&str> = dropping_inbound_ids.iter().map(String::as_str).collect();
    let mut leftover: Vec<(String, String)> = Vec::new();
    let mut inbound_ids_set: HashSet<String> = HashSet::new();
    for chunk in home_user_ids.chunks(SQLITE_CHUNK_SIZE) {
        let ph = placeholders(chunk.len());
        let p: Vec<&dyn rusqlite::ToSql> = chunk.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
        let sql = format!("SELECT user_id, inbound_id FROM nodemgt_grants WHERE user_id IN ({ph})");
        let mut stmt = conn.prepare(&sql)?;
        for item in stmt.query_map(p.as_slice(), |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })? {
            let (uid, iid) = item?;
            if drop_set.contains(iid.as_str()) {
                continue;
            }
            keep.insert(uid.clone());
            inbound_ids_set.insert(iid.clone());
            leftover.push((uid, iid));
        }
    }
    if leftover.is_empty() {
        return Ok((keep, retarget));
    }
    let mut node_by_inbound: HashMap<String, String> = HashMap::new();
    let iids: Vec<String> = inbound_ids_set.into_iter().collect();
    for chunk in iids.chunks(SQLITE_CHUNK_SIZE) {
        let ph = placeholders(chunk.len());
        let p: Vec<&dyn rusqlite::ToSql> = chunk.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
        let sql = format!("SELECT id, node_uuid FROM nodemgt_inbounds WHERE id IN ({ph})");
        let mut stmt = conn.prepare(&sql)?;
        for item in stmt.query_map(p.as_slice(), |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })? {
            let (id, nu) = item?;
            if !nu.trim().is_empty() {
                node_by_inbound.insert(id, nu.trim().to_string());
            }
        }
    }
    for (uid, iid) in leftover {
        if retarget.contains_key(&uid) {
            continue;
        }
        if let Some(nu) = node_by_inbound.get(&iid) {
            retarget.insert(uid, nu.clone());
        }
    }
    Ok((keep, retarget))
}
