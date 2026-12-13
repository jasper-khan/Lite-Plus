use std::collections::{HashMap, HashSet};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use tokio::sync::{Mutex as AsyncMutex, Notify};

use crate::database::accounts::AccountService;
use crate::database::billing::BillingService;
use crate::database::clients::ClientService;
use crate::database::config::{self, ConfigStore};
use crate::database::dbcore::DbCore;
use crate::database::metricstore::MetricStoreService;
use crate::database::notification;
use crate::database::ping_tasks::PingTaskService;
use crate::database::return_route::ReturnRouteService;
use crate::database::trafficledger::TrafficLedgerService;
use crate::nodemgt::control::NodeMgtControl;
use crate::nodemgt::ops::NodeMgtOps;
use crate::nodemgt::store::NodeMgtStore;
use crate::nodemgt::subhttp::SubHttpService;
use crate::rpc::RpcRegistry;
use crate::utils::cloudflared::CloudflaredManager;
use crate::utils::corn::CronManager;
use crate::utils::geoip::GeoIpService;
use crate::utils::helper_ipc::HelperClient;
use crate::utils::httpsserver::HttpsManager;
use crate::utils::log;
use crate::utils::message_sender::MessageSenderService;
use crate::utils::notifier::NotifierService;
use crate::utils::renewal;
use crate::web::agent::{AgentHub, PresenceHooks};
use crate::web::api_admin::{PendingTwoFactor, ThemeMarketCache};
use crate::web::backup::RestoreGate;
use crate::web::firewall::FirewallService;
use crate::web::jsonrpc::VisitorAuditRateLimiter;
use crate::web::mcp::{self, McpService};
use crate::web::oauth::OAuthManager;
use crate::web::passkey::PasskeyManager;
use crate::web::protection::ProtectionService;
use crate::web::remote::RemoteSessionManager;
use crate::web::remotectl::RemoteCtlService;
use crate::web::rpc_s2::DashboardTrafficRankItem;
use crate::web::scheduledexec::ScheduledExecService;
use crate::web::security::CorsController;
use crate::web::upload::UploadStore;
use crate::web::ws_clients::WsClientsSnapshotCache;

pub struct AppState {
    pub db: Arc<DbCore>,
    pub config: Arc<ConfigStore>,
    pub accounts: Arc<AccountService>,
    pub clients: Arc<ClientService>,
    pub metrics: Arc<MetricStoreService>,
    pub traffic_ledger: Arc<TrafficLedgerService>,
    pub agent_hub: Arc<AgentHub>,
    pub geoip: Arc<GeoIpService>,
    pub cloudflared: Arc<CloudflaredManager>,
    pub https_mgr: Arc<HttpsManager>,
    pub uploads: Arc<UploadStore>,
    pub ws_clients_cache: Arc<WsClientsSnapshotCache>,
    pub restore_gate: Arc<RestoreGate>,
    pub dashboard_today_cache:
        Mutex<Option<(String, DateTime<Utc>, Vec<DashboardTrafficRankItem>)>>,
    pub http_listen: Mutex<String>,
    pub auto_exit_on_backup_restore: AtomicBool,
    pub rpc: Arc<RpcRegistry>,
    pub cors: Arc<CorsController>,
    pub oauth: Arc<OAuthManager>,
    pub passkey: Arc<PasskeyManager>,
    pub pending_2fa: Mutex<HashMap<String, PendingTwoFactor>>,
    pub visitor_limiter: Mutex<VisitorAuditRateLimiter>,
    pub theme_mutation_mu: Mutex<()>,
    pub theme_update_all_busy: AtomicBool,
    pub theme_auto_update_wake: Arc<Notify>,
    pub theme_market_cache: Mutex<ThemeMarketCache>,
    pub db_maintenance_mu: AsyncMutex<()>,
    // Batch S3 services
    pub cron: Arc<CronManager>,
    pub helper: Arc<HelperClient>,
    pub message_sender: Arc<MessageSenderService>,
    pub ping_tasks: Arc<PingTaskService>,
    pub return_route: Arc<ReturnRouteService>,
    pub notifier: Arc<NotifierService>,
    pub billing: Arc<BillingService>,
    // Batch S4 services
    pub remotectl: Arc<RemoteCtlService>,
    pub remote_sessions: Arc<RemoteSessionManager>,
    pub scheduled_exec: Arc<ScheduledExecService>,
    pub mcp: Arc<McpService>,
    // Batch S5 services
    pub firewall: Arc<FirewallService>,
    pub protection: Arc<ProtectionService>,
    // Batch S6 services
    pub nodemgt_store: Arc<NodeMgtStore>,
    pub nodemgt_control: Arc<NodeMgtControl>,
    pub nodemgt_ops: Arc<NodeMgtOps>,
    pub nodemgt_subhttp: Arc<SubHttpService>,
}

impl AppState {
    pub fn initialize(db: Arc<DbCore>) -> Result<Arc<Self>, String> {
        let cfg = Arc::new(ConfigStore::new(Arc::clone(&db)));
        let accounts = Arc::new(AccountService::new(Arc::clone(&db), Arc::clone(&cfg)));
        let clients = Arc::new(ClientService::new(Arc::clone(&db), Arc::clone(&cfg)));
        let default_metric_sqlite = db.data_dir.join("metrics.db");
        let metrics = Arc::new(MetricStoreService::new(
            Arc::clone(&db),
            Arc::clone(&cfg),
            default_metric_sqlite,
        ));
        let traffic_ledger = Arc::new(TrafficLedgerService::new(Arc::clone(&db)));
        let agent_hub = Arc::new(AgentHub::new());
        let geoip = Arc::new(GeoIpService::new(db.data_dir.clone()));
        let cloudflared = Arc::new(CloudflaredManager::new(
            db.data_dir.clone(),
            Arc::clone(&cfg),
        ));
        let https_mgr = Arc::new(HttpsManager::new());
        let uploads = Arc::new(UploadStore::new(db.data_dir.join(".uploading")));
        let ws_clients_cache = Arc::new(WsClientsSnapshotCache::new());
        let restore_gate = Arc::new(RestoreGate::default());
        let rpc = RpcRegistry::new();

        cfg.preserve_legacy_https_listen()?;
        accounts
            .migrate_stored_secrets()
            .map_err(|e| format!("failed to migrate account secrets: {e}"))?;

        crate::web::public_ui::ensure_bundled_themes(&db.data_dir, &cfg)?;
        cfg.normalize_startup_settings()?;

        if !cfg.has_key(config::SESSION_TTL_CAPPED_KEY)? {
            accounts
                .cap_legacy_session_expires(accounts.session_ttl())
                .map_err(|e| e.to_string())?;
            cfg.set(config::SESSION_TTL_CAPPED_KEY, &true)?;
        }

        let settings = cfg.get_settings()?;
        let cors = CorsController::new(
            settings.cors_origin_check_enabled,
            settings.cors_allowed_origins.clone(),
        );
        let oauth = Arc::new(OAuthManager::new());
        if let Err(err) = oauth.initialize(&db, &cfg) {
            log::error("server", &format!("Failed to initialize OAuth provider: {err}"));
            crate::database::auditlog::event_pairs(
                &db,
                "",
                "",
                "error",
                "audit.oauth_init_fail",
                &[("error", &err)],
            );
        }

        let theme_auto_update_wake = Arc::new(Notify::new());
        let cron = Arc::new(CronManager::new());
        let helper = HelperClient::new(None);
        let message_sender =
            MessageSenderService::new(Arc::clone(&db), Arc::clone(&cfg), Arc::clone(&helper));
        let ping_tasks = Arc::new(PingTaskService::new(
            Arc::clone(&db),
            Arc::clone(&cfg),
            Arc::clone(&metrics),
            Arc::clone(&agent_hub),
            Arc::clone(&cron),
        ));
        let ext_rules = Some(db.data_dir.join("return_route_signatures.json"));
        let bgp_rules = Some(db.data_dir.join("return_route_bgp_prefixes.json"));
        let return_route = Arc::new(ReturnRouteService::new(
            Arc::clone(&db),
            Arc::clone(&metrics),
            Arc::clone(&agent_hub),
            Arc::clone(&cron),
            Arc::clone(&message_sender),
            ext_rules,
            bgp_rules,
        ));
        let notifier = Arc::new(NotifierService::new(
            Arc::clone(&db),
            Arc::clone(&cfg),
            Arc::clone(&clients),
            Arc::clone(&metrics),
            Arc::clone(&traffic_ledger),
            Arc::clone(&agent_hub),
            Arc::clone(&geoip),
            Arc::clone(&cron),
            Arc::clone(&message_sender),
        ));
        let billing = Arc::new(BillingService::new(Arc::clone(&db)));
        let passkey = Arc::new(PasskeyManager::new());

        // Batch S4 services
        let remotectl = Arc::new(RemoteCtlService::new(Arc::clone(&accounts)));
        let remote_sessions = Arc::new(RemoteSessionManager::new(
            Arc::clone(&db),
            Arc::clone(&cfg),
            Arc::clone(&accounts),
            Arc::clone(&clients),
            Arc::clone(&metrics),
            Arc::clone(&agent_hub),
        ));
        let scheduled_exec = Arc::new(ScheduledExecService::new(
            Arc::clone(&db),
            Arc::clone(&cfg),
            Arc::clone(&accounts),
            Arc::clone(&clients),
            Arc::clone(&metrics),
            Arc::clone(&agent_hub),
            Arc::clone(&remotectl),
        ));
        // Batch S6 nodemgt core services (constructed before McpService so MCP can expose nodemgt_* tools)
        let nodemgt_store = Arc::new(NodeMgtStore::new(Arc::clone(&db)));
        if let Err(err) = nodemgt_store.startup_housekeeping() {
            log::warn("nodemgt", &format!("nodemgt startup housekeeping warning: {err}"));
        }
        let nodemgt_control = NodeMgtControl::new(
            Arc::clone(&nodemgt_store),
            Arc::clone(&agent_hub),
            Arc::clone(&metrics),
        );
        let nodemgt_ops = NodeMgtOps::new(Arc::clone(&nodemgt_store), Arc::clone(&nodemgt_control));
        let nodemgt_subhttp = SubHttpService::new(
            Arc::clone(&nodemgt_store),
            Arc::clone(&cfg),
            Arc::clone(&helper),
        );

        let mcp = Arc::new(McpService::new(
            Arc::clone(&db),
            Arc::clone(&cfg),
            Arc::clone(&accounts),
            Arc::clone(&clients),
            Arc::clone(&metrics),
            Arc::clone(&agent_hub),
            Arc::clone(&remote_sessions),
            Arc::clone(&nodemgt_store),
            Arc::clone(&nodemgt_control),
            Arc::clone(&nodemgt_ops),
        ));

        // Batch S5 services
        let firewall = Arc::new(FirewallService::new(
            Arc::clone(&db),
            Arc::clone(&cfg),
            Arc::clone(&clients),
            Arc::clone(&metrics),
            Arc::clone(&agent_hub),
        ));
        let protection = Arc::new(ProtectionService::new(
            Arc::clone(&db),
            Arc::clone(&cfg),
            Arc::clone(&clients),
            Arc::clone(&metrics),
            Arc::clone(&agent_hub),
            Arc::clone(&firewall),
        ));

        // Wire S4 cross-module hooks (matching Go init() registrations)
        {
            let rs_login = Arc::clone(&remote_sessions);
            let rs_user = Arc::clone(&remote_sessions);
            let rs_all = Arc::clone(&remote_sessions);
            remotectl.set_close_session_hooks(
                Arc::new(move |login_session| rs_login.close_login_sessions(login_session)),
                Arc::new(move |user_uuid| rs_user.close_user_sessions(user_uuid)),
                Arc::new(move || rs_all.close_all_sessions()),
            );

            let mcp_login = Arc::clone(&mcp);
            let mcp_all = Arc::clone(&mcp);
            remotectl.set_revoke_listeners(
                Arc::new(move |login_session| mcp_login.revoke_login_leases(login_session)),
                Arc::new(move || {
                    let _ = mcp_all.revoke_all_active(mcp::REASON_REMOTE_OFF);
                }),
            );

            let mcp_term = Arc::clone(&mcp);
            remote_sessions.set_mcp_lease_validator(Arc::new(move |lease_id, user_uuid, node_uuid| {
                mcp_term.validate_terminal_lease(lease_id, user_uuid, node_uuid)
            }));

            let rctl_sec = Arc::clone(&remotectl);
            let sched_sec = Arc::clone(&scheduled_exec);
            let mcp_sec = Arc::clone(&mcp);
            accounts.add_user_security_listener(Arc::new(move |user_uuid| {
                rctl_sec.revoke_user(user_uuid);
                if let Err(err) = sched_sec.stop_for_owner(user_uuid) {
                    log::error(
                        "scheduled_exec",
                        &format!("failed to stop scheduled execs after security change for {user_uuid}: {err}"),
                    );
                }
                mcp_sec.revoke_user(user_uuid);
            }));

            let db_exp = Arc::clone(&db);
            let mcp_exp = Arc::clone(&mcp);
            agent_hub.set_expired_v2_exec_handler(Arc::new(move |uuid, task_id| {
                let now = Utc::now();
                if let Err(err) = crate::database::tasks::save_incoming_task_result(
                    &db_exp,
                    task_id,
                    uuid,
                    crate::protocol::v2::DELIVERY_TIMEOUT_TASK_RESULT,
                    crate::protocol::v2::TASK_RESULT_STATUS_INTERRUPTED,
                    -1,
                    now,
                ) {
                    log::error(
                        "rpc",
                        &format!("failed to persist exec delivery timeout for task {task_id} client {uuid}: {err}"),
                    );
                }
                mcp_exp.complete_operation(
                    task_id,
                    uuid,
                    &crate::protocol::v2::TaskResultParams {
                        task_id: task_id.to_string(),
                        result: crate::protocol::v2::DELIVERY_TIMEOUT_TASK_RESULT.to_string(),
                        exit_code: -1,
                        finished_at: now,
                        status: crate::protocol::v2::TASK_RESULT_STATUS_INTERRUPTED.to_string(),
                    },
                );
            }));
        }

        if let Err(err) = mcp.invalidate_active_leases() {
            log::warn("mcp", &format!("failed to invalidate active MCP leases on startup: {err}"));
        }

        // Wire auto-renewal hook on notifier
        {
            let db_r = Arc::clone(&db);
            let clients_r = Arc::clone(&clients);
            let hub_r = Arc::clone(&agent_hub);
            let sender_r = Arc::clone(&message_sender);
            notifier.set_auto_renewal_hook(Arc::new(move |client| {
                let db_r = Arc::clone(&db_r);
                let clients_r = Arc::clone(&clients_r);
                let hub_r = Arc::clone(&hub_r);
                let sender_r = Arc::clone(&sender_r);
                Box::pin(async move {
                    renewal::check_and_auto_renewal(&db_r, &clients_r, &hub_r, &sender_r, &client);
                })
            }));
        }

        // Wire AgentHub POST presence hooks to notifier
        {
            let n_on = Arc::clone(&notifier);
            let n_re = Arc::clone(&notifier);
            let n_off = Arc::clone(&notifier);
            agent_hub.set_presence_hooks(PresenceHooks {
                on_online: Arc::new(move |uuid, conn_id| {
                    n_on.notify_online_async(uuid, conn_id);
                }),
                on_rebind: Arc::new(move |uuid, old_id, new_id| {
                    n_re.rebind_online_connection(uuid, old_id, new_id);
                }),
                on_offline: Arc::new(move |uuid, conn_id| {
                    n_off.offline_notification(uuid, conn_id);
                }),
            });
        }

        let state = Arc::new(Self {
            db: Arc::clone(&db),
            config: Arc::clone(&cfg),
            accounts,
            clients,
            metrics,
            traffic_ledger,
            agent_hub,
            geoip: Arc::clone(&geoip),
            cloudflared,
            https_mgr,
            uploads,
            ws_clients_cache,
            restore_gate,
            dashboard_today_cache: Mutex::new(None),
            http_listen: Mutex::new(crate::database::dbcore::DEFAULT_PLUS_HTTP_LISTEN.to_string()),
            auto_exit_on_backup_restore: AtomicBool::new(false),
            rpc,
            cors: Arc::clone(&cors),
            oauth: Arc::clone(&oauth),
            passkey,
            pending_2fa: Mutex::new(HashMap::new()),
            visitor_limiter: Mutex::new(VisitorAuditRateLimiter::new()),
            theme_mutation_mu: Mutex::new(()),
            theme_update_all_busy: AtomicBool::new(false),
            theme_auto_update_wake: Arc::clone(&theme_auto_update_wake),
            theme_market_cache: Mutex::new(ThemeMarketCache::default()),
            db_maintenance_mu: AsyncMutex::new(()),
            cron,
            helper,
            message_sender: Arc::clone(&message_sender),
            ping_tasks,
            return_route,
            notifier: Arc::clone(&notifier),
            billing,
            remotectl,
            remote_sessions,
            scheduled_exec,
            mcp,
            firewall,
            protection,
            nodemgt_store,
            nodemgt_control,
            nodemgt_ops,
            nodemgt_subhttp: Arc::clone(&nodemgt_subhttp),
        });

        // Register S1, S2, S3, S4, S5 & S6 RPC methods
        crate::web::jsonrpc::register_s1_methods(&state);
        crate::web::rpc_s2::register_s2_methods(&state);
        crate::web::rpc_s3::register_s3_methods(&state);
        crate::web::rpc_s4::register_s4_methods(&state);
        crate::web::rpc_s5::register_s5_methods(&state);
        crate::web::rpc_s6::register_s6_methods(&state);

        // Register hot-reload config subscribers
        let cors_sub = Arc::clone(&cors);
        cfg.subscribe(Arc::new(move |event| {
            cors_sub.update(event);
        }));

        let wake_sub = Arc::clone(&theme_auto_update_wake);
        cfg.subscribe(Arc::new(move |event| {
            if event.is_changed(config::THEME_AUTO_UPDATE_ENABLED_KEY)
                || event.is_changed(config::THEME_AUTO_UPDATE_INTERVAL_HOURS_KEY)
            {
                wake_sub.notify_one();
            }
        }));

        let oauth_sub = Arc::clone(&oauth);
        let db_sub = Arc::clone(&db);
        cfg.subscribe(Arc::new(move |event| {
            if let Some(mut name) = event.get_changed_as::<String>(config::OAUTH_PROVIDER_KEY) {
                if name.is_empty() || name == "none" {
                    name = "github".to_string();
                }
                match crate::web::oauth::get_oidc_config_by_name(&db_sub, &name) {
                    Ok(Some(p)) => {
                        if let Err(err) = oauth_sub.load_provider(&p.name, &p.addition) {
                            crate::database::auditlog::event_pairs(
                                &db_sub,
                                "",
                                "",
                                "error",
                                "audit.oidc_load_fail",
                                &[("error", &err)],
                            );
                        }
                    }
                    Ok(None) => {
                        let _ = oauth_sub.load_provider(&name, "{}");
                    }
                    Err(err) => {
                        log::error("server", &format!("Failed to get OIDC provider config: {err}"));
                    }
                }
            }
        }));

        let geo_sub = Arc::clone(&geoip);
        let db_geo = Arc::clone(&db);
        let cfg_geo = Arc::clone(&cfg);
        cfg.subscribe(Arc::new(move |event| {
            if event.is_changed(config::GEO_IP_PROVIDER_KEY)
                || event.is_changed(config::GEO_IP_ENABLED_KEY)
            {
                geo_sub.init_from_config(&db_geo, &cfg_geo);
            }
        }));

        let sender_sub = Arc::clone(&message_sender);
        cfg.subscribe(Arc::new(move |event| {
            if event.is_changed(config::NOTIFICATION_ROUTES_KEY) {
                let s = Arc::clone(&sender_sub);
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        s.initialize().await;
                    });
                }
            }
        }));

        let notifier_sub = Arc::clone(&notifier);
        cfg.subscribe(Arc::new(move |event| {
            if event.is_changed(config::TRAFFIC_REPORT_TIME_KEY) {
                if let Err(e) = notifier_sub.reload_traffic_report_schedule() {
                    log::error(
                        "server",
                        &format!("Failed to reload traffic report schedule: {e}"),
                    );
                }
            }
        }));

        let subhttp_sub = Arc::clone(&nodemgt_subhttp);
        cfg.subscribe(Arc::new(move |event| {
            let changed_https = event
                .new
                .keys()
                .chain(event.old.keys())
                .any(|k| k.to_ascii_lowercase().starts_with("https_"));
            if changed_https {
                subhttp_sub.invalidate_cache();
            }
        }));

        Ok(state)
    }

    /// Initializes asynchronous S2 & S3 stores/providers BEFORE listen bind and restore commit
    /// (does not start background schedules, batchers, or outbound notifications yet).
    pub async fn init_stores_before_bind(&self) -> Result<(), String> {
        if let Err(e) = self.metrics.initialize().await {
            let params = HashMap::from([("error".to_string(), e.clone())]);
            crate::database::auditlog::event(
                &self.db,
                "",
                "",
                "error",
                "audit.metric_init_fail",
                Some(&params),
            );
            return Err(e);
        }
        if let Err(e) = self.metrics.run_startup_migration().await {
            let params = HashMap::from([("error".to_string(), e.clone())]);
            crate::database::auditlog::event(
                &self.db,
                "",
                "",
                "error",
                "audit.metric_startup_fail",
                Some(&params),
            );
            return Err(format!("startup metric migration failed: {e}"));
        }
        if let Err(e) = self.metrics.process_pending_cleanup_jobs().await {
            log::warn("metrics", &format!("pending metric cleanup warning: {e}"));
        }
        let (valid_entities, valid_pings) = self
            .collect_valid_metric_targets()
            .map_err(|e| format!("collect valid metric targets: {e}"))?;
        self.metrics
            .cleanup_orphaned_data(&valid_entities, &valid_pings)
            .await
            .map_err(|e| format!("orphan metric cleanup failed: {e}"))?;
        self.geoip.init_from_config(&self.db, &self.config);

        // S3 startup initialization (pure DB/provider prep)
        let now = Utc::now();
        if let Err(e) = self.billing.ensure_initial_price_versions(now) {
            log::warn("billing", &format!("initial price versions warning: {e}"));
        }
        if let Err(e) = self.billing.reconcile_stored_currencies() {
            log::warn("billing", &format!("reconcile stored currencies warning: {e}"));
        }
        if let Err(e) = self.billing.close_orphaned_price_versions(now) {
            log::warn("billing", &format!("close orphaned price versions warning: {e}"));
        }
        if let Err(e) = self.billing.apply_upgrade_fx("").await {
            log::warn("billing", &format!("apply upgrade FX warning: {e}"));
        }
        self.message_sender.initialize().await;
        if let Err(e) = notification::ensure_traffic_report_metric_retention(
            &self.db,
            &self.metrics,
            &self.traffic_ledger,
        )
        .await
        {
            log::warn(
                "server",
                &format!("ensure traffic report metric retention warning: {e}"),
            );
        }
        Ok(())
    }

    /// Starts side-effecting background workers and schedules AFTER listen bind & restore commit.
    pub fn start_background_after_commit(&self) {
        self.metrics.start_report_batcher();
        self.return_route.start_background();
        if let Err(e) = self.ping_tasks.reload_schedule() {
            log::warn("server", &format!("reload ping schedule warning: {e}"));
        }
        if let Err(e) = self.return_route.reload_schedule() {
            log::warn("server", &format!("reload return route schedule warning: {e}"));
        }
        if let Err(e) = self.notifier.reload_load_notification_schedule() {
            log::warn(
                "server",
                &format!("reload load notification schedule warning: {e}"),
            );
        }
        self.notifier.init_traffic_report_schedule();
        if let Err(e) = self.notifier.init_ping_loss_schedule() {
            log::warn("server", &format!("init ping loss schedule warning: {e}"));
        }
        self.notifier.resume_offline_notifications();
    }

    /// Convenience combined initializer used by integration tests.
    pub async fn init_async_stores(&self) -> Result<(), String> {
        self.init_stores_before_bind().await?;
        self.start_background_after_commit();
        Ok(())
    }

    fn collect_valid_metric_targets(
        &self,
    ) -> Result<(HashSet<String>, HashMap<u64, HashSet<String>>), String> {
        let all_clients = self.clients.get_all_client_basic_info()?;
        let valid_entities: HashSet<String> =
            all_clients.iter().map(|c| c.uuid.clone()).collect();
        let valid_pings = self.db.with_conn(|conn| {
            let mut stmt = conn.prepare("SELECT id, clients FROM ping_tasks")?;
            let rows = stmt.query_map([], |r| {
                let id = r.get::<_, i64>(0)?.max(0) as u64;
                let raw = r.get::<_, Option<String>>(1)?.unwrap_or_default();
                Ok((id, raw))
            })?;
            let mut map: HashMap<u64, HashSet<String>> = HashMap::new();
            for row in rows {
                let (id, raw) = row?;
                let list: Vec<String> = serde_json::from_str(&raw).unwrap_or_default();
                let set: HashSet<String> = list
                    .into_iter()
                    .filter(|u| valid_entities.contains(u))
                    .collect();
                map.insert(id, set);
            }
            Ok(map)
        })?;
        Ok((valid_entities, valid_pings))
    }
}
