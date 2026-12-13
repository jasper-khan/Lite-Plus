use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use clap::{Parser, Subcommand};
use serde_json::json;

use crate::database::accounts::AccountService;
use crate::database::auditlog;
use crate::database::config::{self, ConfigStore};
use crate::database::dbcore::{self, DbCore, DEFAULT_DATABASE_FILE};
use crate::database::metricstore::COMPACT_STEP_INTERVAL;
use crate::utils::{log, selfupdate, version};
use crate::web::backup;
use crate::web::install::InstallController;
use crate::web::router::{build_install_router, build_router};
use crate::web::state::AppState;

#[derive(Parser, Debug)]
#[command(
    name = "Lite-Plus",
    about = "Lite-Plus is a simple server monitoring tool",
    long_about = "Lite-Plus is a simple server monitoring tool.\nMade by Nomi with love."
)]
pub struct Cli {
    /// Database type (sqlite)
    #[arg(short = 't', long = "db-type", default_value = "sqlite", global = true)]
    pub db_type: String,

    /// SQLite database file path
    #[arg(
        short = 'd',
        long = "database",
        default_value = DEFAULT_DATABASE_FILE,
        global = true
    )]
    pub database: String,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Start the server
    Server {
        /// Listen address [env: LITE_LISTEN]
        #[arg(short = 'l', long = "listen")]
        listen: Option<String>,
    },
    /// Print the Lite-Plus version
    Version {
        /// Print machine-readable JSON
        #[arg(long = "json")]
        json_output: bool,
    },
    /// Force change password
    Chpasswd {
        /// New password
        #[arg(short = 'p', long = "password")]
        password: Option<String>,
    },
    /// Force disable 2FA
    #[command(name = "disable-2fa")]
    Disable2fa,
    /// Force permit password login
    #[command(name = "permit-login")]
    PermitLogin,
    /// Internal self-update helper subprocess
    #[command(name = "_self-update-helper", hide = true)]
    SelfUpdateHelper {
        /// Path to the helper JSON configuration file
        config_path: String,
    },
}

fn resolve_data_dir(db_file: &str) -> PathBuf {
    let trimmed = db_file.trim();
    if !trimmed.is_empty() {
        if let Some(parent) = Path::new(trimmed).parent() {
            if !parent.as_os_str().is_empty() && parent != Path::new(".") {
                return parent.to_path_buf();
            }
        }
    }
    PathBuf::from("./data")
}

fn validate_db_type(db_type: &str) -> Result<(), String> {
    let norm = db_type.trim().to_ascii_lowercase();
    if norm.is_empty() || norm == "sqlite" || norm == "sqlite3" {
        Ok(())
    } else {
        Err(format!(
            "unsupported main database type {db_type:?}: Lite-Plus uses SQLite for the main database"
        ))
    }
}

pub async fn execute() -> i32 {
    let cli = Cli::parse();
    execute_cli(cli).await
}

pub async fn execute_cli(cli: Cli) -> i32 {
    match cli.command {
        Some(Commands::SelfUpdateHelper { config_path }) => {
            if let Err(e) = selfupdate::run_helper(&config_path) {
                eprintln!("self-update helper error: {e}");
                return 1;
            }
            0
        }
        Some(Commands::Version { json_output }) => {
            if json_output {
                println!(
                    "{}",
                    json!({
                        "version": version::CURRENT_VERSION,
                        "hash": version::VERSION_HASH,
                    })
                );
            } else {
                println!("{} ({})", version::CURRENT_VERSION, version::VERSION_HASH);
            }
            0
        }
        Some(Commands::Chpasswd { password }) => {
            let Some(new_pw) = password.filter(|p| !p.is_empty()) else {
                eprintln!("Usage: Lite-Plus chpasswd -p <password>");
                return 0;
            };
            if let Err(e) = validate_db_type(&cli.db_type) {
                eprintln!("Error: {e}");
                return 1;
            }
            if !Path::new(&cli.database).exists() {
                println!("Database file does not exist.");
                return 0;
            }
            let data_dir = resolve_data_dir(&cli.database);
            let db = match DbCore::open(&cli.database, &data_dir) {
                Ok(d) => Arc::new(d),
                Err(e) => {
                    println!("Error: {e}");
                    return 1;
                }
            };
            let cfg = Arc::new(ConfigStore::new(Arc::clone(&db)));
            let accounts = AccountService::new(Arc::clone(&db), cfg);
            let username = match accounts.first_user() {
                Ok(Some(u)) => u.username,
                Ok(None) => {
                    println!("Error: no user found in database");
                    return 1;
                }
                Err(e) => {
                    println!("Error: {e}");
                    return 1;
                }
            };
            println!("Changing password for user: {username}");
            if let Err(e) = accounts.force_reset_password(&username, &new_pw) {
                println!("Error: {e}");
                return 1;
            }
            println!("Password changed successfully, new password: {new_pw}");
            if let Err(e) = accounts.delete_all_sessions() {
                println!("Unable to force logout of other devices: {e}");
                return 1;
            }
            println!("Please restart the server to apply the changes.");
            0
        }
        Some(Commands::Disable2fa) => {
            if let Err(e) = validate_db_type(&cli.db_type) {
                eprintln!("Error: {e}");
                return 1;
            }
            let data_dir = resolve_data_dir(&cli.database);
            let db = match DbCore::open(&cli.database, &data_dir) {
                Ok(d) => Arc::new(d),
                Err(e) => {
                    println!("Error: {e}");
                    return 1;
                }
            };
            let cfg = Arc::new(ConfigStore::new(Arc::clone(&db)));
            let accounts = AccountService::new(Arc::clone(&db), cfg);
            if let Err(e) = accounts.disable_all_2fa() {
                println!("Error: {e}");
                return 1;
            }
            println!("2FA has been disabled.");
            println!("Please restart the server to apply the changes.");
            0
        }
        Some(Commands::PermitLogin) => {
            if let Err(e) = validate_db_type(&cli.db_type) {
                eprintln!("Error: {e}");
                return 1;
            }
            let data_dir = resolve_data_dir(&cli.database);
            let db = match DbCore::open(&cli.database, &data_dir) {
                Ok(d) => Arc::new(d),
                Err(e) => {
                    println!("Error: {e}");
                    return 1;
                }
            };
            let cfg = ConfigStore::new(Arc::clone(&db));
            if let Err(e) = cfg.set(config::DISABLE_PASSWORD_LOGIN_KEY, &false) {
                println!("Error: {e}");
                return 1;
            }
            println!("Password login has been permitted.");
            println!("Please restart the server to apply the changes.");
            0
        }
        Some(Commands::Server { listen }) => {
            if let Err(e) = run_server(&cli.db_type, &cli.database, listen).await {
                log::error("server", &format!("server exited with error: {e}"));
                return 1;
            }
            0
        }
        None => {
            if let Err(e) = run_server(&cli.db_type, &cli.database, None).await {
                log::error("server", &format!("server exited with error: {e}"));
                return 1;
            }
            0
        }
    }
}

#[cfg(target_os = "linux")]
fn disable_transparent_huge_pages() -> Result<(), std::io::Error> {
    let rc = unsafe { libc::prctl(libc::PR_SET_THP_DISABLE, 1, 0, 0, 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "linux"))]
fn disable_transparent_huge_pages() -> Result<(), std::io::Error> {
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn transparent_huge_pages_disabled_flag() -> Result<i32, std::io::Error> {
    let rc = unsafe { libc::prctl(libc::PR_GET_THP_DISABLE, 0, 0, 0, 0) };
    if rc >= 0 {
        Ok(rc)
    } else {
        Err(std::io::Error::last_os_error())
    }
}

pub fn report_transparent_huge_pages() {
    if let Err(err) = disable_transparent_huge_pages() {
        log::warn("server", &format!("disable transparent huge pages: {err}"));
        return;
    }
    if !cfg!(target_os = "linux") {
        return;
    }
    log::info("server", "transparent huge pages disabled");
}

pub async fn run_server(
    db_type: &str,
    db_file: &str,
    listen_flag: Option<String>,
) -> Result<(), String> {
    validate_db_type(db_type)?;
    report_transparent_huge_pages();
    let data_dir = resolve_data_dir(db_file);

    // Apply any staged backup restore BEFORE opening SQLite databases
    match backup::apply_pending_backup_restore_for_db(&data_dir, Some(Path::new(db_file))) {
        Ok(true) => log::info("backup", "Applied staged backup restore on startup"),
        Ok(false) => {}
        Err(e) => {
            return Err(format!("apply pending backup restore: {e}"));
        }
    }

    let raw_listen = match listen_flag.filter(|s| !s.trim().is_empty()) {
        Some(l) => l,
        None => match std::env::var("LITE_LISTEN") {
            Ok(v) if !v.trim().is_empty() => v,
            _ => dbcore::resolve_default_http_listen(&data_dir),
        },
    };
    let listen_addr = dbcore::normalize_http_listen_addr(&raw_listen)?;
    if let Err(e) = dbcore::remember_http_listen(&data_dir, &listen_addr) {
        log::warn("server", &format!("persist HTTP listen address: {e}"));
    }

    let db = Arc::new(DbCore::open(db_file, &data_dir)?);
    let state = AppState::initialize(Arc::clone(&db))?;
    *state.http_listen.lock().unwrap() = listen_addr.clone();
    state
        .auto_exit_on_backup_restore
        .store(true, Ordering::Relaxed);
    let _ = state.uploads.cleanup_all();

    // First-run installation wizard mode
    if state.db.user_count()? == 0 {
        log::info(
            "server",
            &format!("First run detected; starting installation wizard on {listen_addr}"),
        );
        let ctrl = InstallController::new(Arc::clone(&state));
        ctrl.activate();
        let router = build_install_router(Arc::clone(&state), Arc::clone(&ctrl));
        let listener = tokio::net::TcpListener::bind(&listen_addr)
            .await
            .map_err(|e| format!("bind {listen_addr}: {e}"))?;

        let ctrl_wait = Arc::clone(&ctrl);
        let completed_by_user = Arc::new(AtomicBool::new(false));
        let completed_flag = Arc::clone(&completed_by_user);
        serve_with_bounded_shutdown(
            listener,
            router,
            async move {
                tokio::select! {
                    _ = ctrl_wait.wait_done() => {
                        completed_flag.store(true, Ordering::SeqCst);
                    }
                    _ = shutdown_signal_future() => {
                        completed_flag.store(false, Ordering::SeqCst);
                    }
                }
            },
            Duration::from_secs(10),
        )
        .await
        .map_err(|e| format!("install server error: {e}"))?;

        if !completed_by_user.load(Ordering::SeqCst) {
            log::info("server", "Install wizard cancelled by shutdown signal");
            return Ok(());
        }
        log::info(
            "server",
            "Installation completed; transitioning to full Lite-Plus server",
        );
    }

    // 1. Initialize stores/providers (pure setup, no background schedules or outbound side effects yet)
    if let Err(e) = state.init_stores_before_bind().await {
        if backup::has_pending_restore(&state.db.data_dir) {
            let _ = backup::rollback_pending_restore(&state.db.data_dir);
        }
        return Err(e);
    }

    let router = build_router(Arc::clone(&state));
    state
        .https_mgr
        .set_router_and_http_listen(router.clone(), listen_addr.clone());

    // 2. Bind HTTP listener BEFORE committing restore or starting background workers
    let listener = match tokio::net::TcpListener::bind(&listen_addr).await {
        Ok(l) => l,
        Err(e) => {
            if backup::has_pending_restore(&state.db.data_dir) {
                let _ = backup::rollback_pending_restore(&state.db.data_dir);
            }
            return Err(format!("bind {listen_addr}: {e}"));
        }
    };

    // 3. Commit staged backup restore (fatal on failure with rollback, matching Go CommitRestore)
    if backup::has_pending_restore(&state.db.data_dir) {
        if let Err(e) = backup::commit_pending_restore(&state.db.data_dir, &state.accounts) {
            drop(listener);
            let _ = backup::rollback_pending_restore(&state.db.data_dir);
            return Err(format!("commit pending backup restore failed: {e}"));
        }
        state.remotectl.revoke_all();
    }

    // 4. Start background batcher, schedules, cron jobs, subhttp, HTTPS & cloudflared AFTER bind+commit
    state.start_background_after_commit();

    // Register S3 cron jobs matching Go cmd/app.go
    {
        let bj = crate::database::billing::beijing_offset();
        let n_traffic = Arc::clone(&state.notifier);
        if let Err(e) = state.cron.add_job(
            "notifier:traffic",
            "@every 1m",
            false,
            Arc::new(move || {
                let n = Arc::clone(&n_traffic);
                Box::pin(async move { n.check_traffic().await })
            }),
        ) {
            log::error("server", &format!("Failed to add traffic notification task: {e}"));
        }

        let n_renew = Arc::clone(&state.notifier);
        if let Err(e) = state.cron.add_job(
            "notifier:renewal",
            "@every 1m",
            true,
            Arc::new(move || {
                let n = Arc::clone(&n_renew);
                Box::pin(async move { n.check_auto_renewal_scheduled_work().await })
            }),
        ) {
            log::error("server", &format!("Failed to add auto-renewal scheduled task: {e}"));
        }

        let n_expire = Arc::clone(&state.notifier);
        if let Err(e) = state.cron.add_job_in_offset(
            "notifier:expire",
            "0 0 9 * * *",
            bj,
            false,
            Arc::new(move || {
                let n = Arc::clone(&n_expire);
                Box::pin(async move { n.check_expire().await })
            }),
        ) {
            log::error("server", &format!("Failed to add expire notification scheduled task: {e}"));
        }

        let b_fx = Arc::clone(&state.billing);
        if let Err(e) = state.cron.add_job(
            "billing:fx-refresh",
            "@every 6h",
            true,
            Arc::new(move || {
                let b = Arc::clone(&b_fx);
                Box::pin(async move {
                    if let Err(err) = b.refresh_fx("").await {
                        log::error("billing", &format!("Failed to refresh reference rates: {err}"));
                    }
                    if let Err(err) = b.backfill_price_version_fx() {
                        log::error("billing", &format!("Failed to backfill billing FX snapshots: {err}"));
                    }
                })
            }),
        ) {
            log::error("billing", &format!("Failed to add reference-rate task: {e}"));
        }

        let b_acc = Arc::clone(&state.billing);
        if let Err(e) = state.cron.add_job_in_offset(
            "billing:accrue",
            "0 10 0 * * *",
            bj,
            false,
            Arc::new(move || {
                let b = Arc::clone(&b_acc);
                Box::pin(async move {
                    let yday = crate::database::billing::yesterday_in_beijing(Utc::now());
                    if let Err(err) = b.ensure_accrued_through(yday) {
                        log::error("billing", &format!("Failed to accrue previous billing day: {err}"));
                    }
                })
            }),
        ) {
            log::error("billing", &format!("Failed to add daily accrual task: {e}"));
        }

        let sched = Arc::clone(&state.scheduled_exec);
        if let Err(e) = state.cron.add_job(
            "exec:schedules",
            "@every 15s",
            false,
            Arc::new(move || {
                let s = Arc::clone(&sched);
                Box::pin(async move {
                    s.tick();
                })
            }),
        ) {
            log::error(
                "server",
                &format!("Failed to add scheduled exec tick task: {e}"),
            );
        }

        let nm_ctrl = Arc::clone(&state.nodemgt_control);
        if let Err(e) = state.cron.add_job(
            "nodemgt:cert-renew",
            "@every 15m",
            false,
            Arc::new(move || {
                let ctrl = Arc::clone(&nm_ctrl);
                Box::pin(async move {
                    match tokio::time::timeout(
                        Duration::from_secs(15 * 60),
                        ctrl.renew_due(Some(Utc::now()), false),
                    )
                    .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => log::warn("nodemgt", &format!("cert auto-renew: {err}")),
                        Err(_) => log::warn("nodemgt", "cert auto-renew timed out"),
                    }
                })
            }),
        ) {
            log::error(
                "server",
                &format!("Failed to add certificate auto-renew task: {e}"),
            );
        }

        let nm_ctrl_boot = Arc::clone(&state.nodemgt_control);
        tokio::spawn(async move {
            match tokio::time::timeout(
                Duration::from_secs(15 * 60),
                nm_ctrl_boot.renew_due(Some(Utc::now()), false),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(err)) => log::warn("nodemgt", &format!("cert auto-renew: {err}")),
                Err(_) => log::warn("nodemgt", "cert auto-renew timed out"),
            }
        });
    }

    if let Err(e) = state.nodemgt_subhttp.start().await {
        log::error("nodemgt-sub", &format!("subscription listener: {e}"));
    }

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let mcp_renew_handle = state.mcp.spawn_renewal_loop(stop_rx.clone());

    // Background periodic cleanup (expired sessions, audit logs, expired v2 events, metric cleanup)
    let bg_state = Arc::clone(&state);
    let mut bg_rx = stop_rx.clone();
    let bg_handle = tokio::spawn(async move {
        let mut session_tick = tokio::time::interval(Duration::from_secs(1800));
        let mut v2_sweep_tick = tokio::time::interval(Duration::from_secs(30));
        let mut dispatch_tick = tokio::time::interval(Duration::from_secs(15));
        let mut cleanup_tick = tokio::time::interval(Duration::from_secs(60));
        let mut compact_tick = tokio::time::interval(COMPACT_STEP_INTERVAL);
        let mut ledger_tick = tokio::time::interval(Duration::from_secs(3600));
        session_tick.tick().await;
        v2_sweep_tick.tick().await;
        dispatch_tick.tick().await;
        cleanup_tick.tick().await;
        compact_tick.tick().await;
        // Run initial traffic ledger maintenance on startup
        if let Err(e) = bg_state
            .traffic_ledger
            .maintain(&bg_state.metrics, Utc::now())
            .await
        {
            log::warn("traffic", &format!("initial traffic ledger maintain: {e}"));
        }
        ledger_tick.tick().await;
        loop {
            tokio::select! {
                _ = bg_rx.changed() => {
                    if *bg_rx.borrow() {
                        break;
                    }
                }
                _ = compact_tick.tick() => {
                    if let Err(e) = bg_state.metrics.compact_step(Utc::now()).await {
                        log::warn("metrics", &format!("compact step warning: {e}"));
                    }
                }
                _ = v2_sweep_tick.tick() => {
                    bg_state.agent_hub.sweep_expired_v2_events();
                }
                _ = dispatch_tick.tick() => {
                    let _ = bg_state.nodemgt_ops.sync_due_traffic_resets(Some(Utc::now()));
                    let _ = bg_state.nodemgt_control.push_pending("");
                    bg_state.firewall.push_pending("");
                    bg_state.protection.push_pending("");
                }
                _ = cleanup_tick.tick() => {
                    if let Err(e) = bg_state.metrics.process_pending_cleanup_jobs().await {
                        log::warn("metrics", &format!("pending cleanup warning: {e}"));
                    }
                }
                _ = ledger_tick.tick() => {
                    if let Err(e) = bg_state
                        .traffic_ledger
                        .maintain(&bg_state.metrics, Utc::now())
                        .await
                    {
                        log::warn("traffic", &format!("traffic ledger maintain: {e}"));
                    }
                }
                _ = session_tick.tick() => {
                    let _ = bg_state.accounts.remove_expired_sessions();
                    auditlog::remove_old_logs(&bg_state.db);
                    let _ = crate::database::tasks::clear_task_results_by_time_before(
                        &bg_state.db,
                        Utc::now() - chrono::Duration::days(30),
                    );
                    if let Err(e) = bg_state.mcp.cleanup_history() {
                        log::warn("mcp", &format!("MCP history cleanup warning: {e}"));
                    }
                    if let Err(e) = bg_state.return_route.cleanup_mainland_data() {
                        log::error("server", &format!("Failed to clean mainland reachability samples: {e}"));
                    }
                    if let Err(e) = bg_state.return_route.cleanup_events() {
                        log::error("server", &format!("Failed to clean expired return route events: {e}"));
                    }
                    if let Err(e) = bg_state.nodemgt_store.cleanup_expired(Utc::now()) {
                        log::error("server", &format!("Failed to clean nodemgt retention data: {e}"));
                    }
                    if let Err(e) = crate::database::protection::prune_expired_activity(&bg_state.db, Utc::now()) {
                        log::error("server", &format!("Failed to clean protection activity: {e}"));
                    }
                }
            }
        }
    });

    // Background scheduled theme auto-update loop
    let theme_auto_handle =
        crate::web::api_admin::spawn_theme_auto_update(Arc::clone(&state), stop_rx.clone());

    match crate::utils::httpsserver::HttpsManager::load_settings(&state.config) {
        Ok(https_settings) => {
            if let Err(e) = state
                .https_mgr
                .start(router.clone(), https_settings, listen_addr.clone())
                .await
            {
                log::error("https", &format!("HTTPS startup failed (HTTP stays active): {e}"));
            }
        }
        Err(e) => {
            log::error("https", &format!("Failed to load HTTPS settings: {e}"));
        }
    }
    if let Err(e) = state.cloudflared.auto_start() {
        log::error("cloudflared", &format!("cloudflared auto-start failed: {e}"));
    }

    log::info(
        "server",
        &format!(
            "Lite-Plus {} listening on http://{}",
            version::CURRENT_VERSION,
            listen_addr
        ),
    );

    serve_with_bounded_shutdown(
        listener,
        router,
        shutdown_signal_future(),
        Duration::from_secs(10),
    )
    .await
    .map_err(|e| format!("http server error: {e}"))?;

    // LIFO Graceful Shutdown
    state.notifier.suppress_offline_notifications();
    state.message_sender.shutdown().await;
    state.cron.stop_all();
    state.return_route.stop_background();
    state.nodemgt_subhttp.shutdown().await;
    state.helper.shutdown().await;
    let _ = stop_tx.send(true);
    state.https_mgr.shutdown();
    let _ = state.cloudflared.stop().await;
    if tokio::time::timeout(Duration::from_secs(8), theme_auto_handle)
        .await
        .is_err()
    {
        log::info(
            "theme",
            "theme auto update did not stop before shutdown timeout",
        );
    }
    let _ = tokio::time::timeout(Duration::from_secs(8), mcp_renew_handle).await;
    let _ = tokio::time::timeout(Duration::from_secs(8), bg_handle).await;
    if let Err(e) = state.metrics.stop_report_batcher().await {
        log::warn("metrics", &format!("stop report batcher: {e}"));
    }
    if let Err(e) = state.metrics.close().await {
        log::warn("metrics", &format!("close metric store: {e}"));
    }
    state.geoip.shutdown();
    auditlog::event(&state.db, "", "", "info", "audit.server_shutdown", None);
    log::info("server", "Server shutdown complete");
    Ok(())
}

async fn serve_with_bounded_shutdown<F>(
    listener: tokio::net::TcpListener,
    router: axum::Router,
    signal: F,
    grace_timeout: Duration,
) -> Result<(), std::io::Error>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let (grace_tx, grace_rx) = tokio::sync::oneshot::channel::<()>();
    let mut serve_handle = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = grace_rx.await;
        })
        .await
    });

    tokio::select! {
        res = &mut serve_handle => {
            return match res {
                Ok(io_res) => io_res,
                Err(e) => Err(std::io::Error::new(std::io::ErrorKind::Other, e.to_string())),
            };
        }
        _ = signal => {
            let _ = grace_tx.send(());
        }
    }

    match tokio::time::timeout(grace_timeout, &mut serve_handle).await {
        Ok(Ok(io_res)) => io_res,
        Ok(Err(e)) => Err(std::io::Error::new(std::io::ErrorKind::Other, e.to_string())),
        Err(_) => {
            log::warn(
                "server",
                "HTTP graceful shutdown timed out after 10s; aborting remaining connections",
            );
            serve_handle.abort();
            Ok(())
        }
    }
}

async fn shutdown_signal_future() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
