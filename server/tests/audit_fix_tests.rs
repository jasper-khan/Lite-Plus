use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{Duration as ChronoDuration, TimeZone, Utc};
use http_body_util::BodyExt;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tower::ServiceExt;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use lite_plus_server::database::auditlog;
use lite_plus_server::database::config;
use lite_plus_server::database::dbcore::DbCore;
use lite_plus_server::database::metricstore::{default_rollup_policy, METRIC_CPU, METRIC_PING_LATENCY};
use lite_plus_server::database::return_route::{ReturnRouteTask, ReturnRouteTaskQuery};
use lite_plus_server::metric::{
    encode_string_map, tags_fingerprint, AggregateQuery, Aggregation, Config as MetricConfig,
    Definition, MetricStore, MetricType, Order, Point, Query as MetricQuery,
};
use lite_plus_server::nodemgt::sub;
use lite_plus_server::protocol::v2;
use lite_plus_server::utils::{instancekey, secretcrypt, selfupdate, timeutil};
use lite_plus_server::web::backup;
use lite_plus_server::web::install::InstallController;
use lite_plus_server::web::public_ui;
use lite_plus_server::web::router::{build_install_router, build_router};
use lite_plus_server::web::state::AppState;
use lite_plus_server::web::upload::{Purpose, UploadError, UploadStore};

fn env_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

struct TestEnvAudit {
    _env_guard: tokio::sync::MutexGuard<'static, ()>,
    dir: TempDir,
    state: Arc<AppState>,
}

impl TestEnvAudit {
    async fn new() -> Self {
        let env_guard = env_lock().lock().await;
        let dir = TempDir::new().expect("tempdir");
        let key_file = dir.path().join("lite-instance.key");
        std::env::set_var("LITE_INSTANCE_KEY_FILE", &key_file);
        instancekey::reload();

        let db_path = dir.path().join("lite.db");
        let db = Arc::new(DbCore::open(&db_path, dir.path()).expect("open db"));
        let state = AppState::initialize(db).expect("init app state");
        state
            .accounts
            .create_account("admin", "AdminPass123")
            .expect("create admin");
        state
            .init_async_stores()
            .await
            .expect("init async stores");
        Self {
            _env_guard: env_guard,
            dir,
            state,
        }
    }

    fn router(&self) -> axum::Router {
        build_router(Arc::clone(&self.state))
    }

    async fn login_admin(&self, app: &axum::Router) -> String {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/login")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"username": "admin", "password": "AdminPass123"}).to_string(),
            ))
            .unwrap();
        let (status, headers, body) = send_req(app, req).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "login failed: {}",
            String::from_utf8_lossy(&body)
        );
        extract_cookie_value(&headers, "session_token").expect("session_token cookie")
    }
}

async fn send_req(
    app: &axum::Router,
    req: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (status, headers, bytes.to_vec())
}

fn extract_cookie_value(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(header::SET_COOKIE) {
        let s = val.to_str().ok()?;
        let first = s.split(';').next()?.trim();
        if let Some((k, v)) = first.split_once('=') {
            if k == name {
                return Some(v.to_string());
            }
        }
    }
    None
}

async fn rpc_call(
    app: &axum::Router,
    cookie: Option<&str>,
    method: &str,
    params: Value,
) -> (StatusCode, Value) {
    let mut b = Request::builder()
        .method(Method::POST)
        .uri("/api/rpc2")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, format!("session_token={c}"));
    }
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let (status, _, bytes) = send_req(app, b.body(Body::from(body.to_string())).unwrap()).await;
    let parsed: Value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|e| panic!("invalid JSON-RPC response ({status}): {e}: {}", String::from_utf8_lossy(&bytes)));
    (status, parsed)
}

#[tokio::test]
async fn test_p0_1_cleanup_expired_preserves_rollups_over_24h_and_metric_store_invariants() {
    let dir = TempDir::new().expect("tempdir");
    let dsn = dir.path().join("metrics.db").to_string_lossy().to_string();
    let mut cfg = MetricConfig::default_sqlite(dsn.clone());
    cfg.rollup_policy = default_rollup_policy();
    let store = MetricStore::open(cfg).await.expect("open metric store");
    let now = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();

    // srv-7 P1-3: write_batch must reject unregistered metrics
    let unreg_err = store
        .write_batch(&[Point::new("unregistered.cpu", "node-1", now, 42.0)])
        .await
        .expect_err("unregistered metric must be rejected");
    assert!(
        unreg_err.contains("not found"),
        "unexpected error for unregistered metric: {unreg_err}"
    );

    // Register sys.cpu_usage with retention_days = 14 (15m raw retention, 48h 1m + 14d 5m/1h rollups)
    store
        .upsert_metric(Definition {
            name: METRIC_CPU.to_string(),
            r#type: MetricType::Gauge,
            unit: "%".to_string(),
            description: "CPU usage".to_string(),
            retention_days: 14,
            metadata: BTreeMap::new(),
            created_at: now,
            updated_at: now,
        })
        .await
        .expect("register cpu metric");

    // Write raw samples 3 days ago (past 24h raw retention, well within 7d/90d rollup tiers)
    // plus a fresh sample 10 minutes ago.
    let old_base = now - ChronoDuration::days(3);
    let mut pts = Vec::new();
    for i in 0..6 {
        pts.push(Point::new(
            METRIC_CPU,
            "node-1",
            old_base + ChronoDuration::seconds(i * 30),
            50.0 + i as f64,
        ));
    }
    pts.push(Point::new(
        METRIC_CPU,
        "node-1",
        now - ChronoDuration::minutes(10),
        12.5,
    ));
    store.write_batch(&pts).await.expect("write points");

    // Compact to create 5m/1h rollups and advance watermark
    let compacted = store
        .compact_metric(METRIC_CPU, now)
        .await
        .expect("compact cpu");
    assert!(compacted > 0, "expected compacted rollups to be written");

    // P0-1: cleanup_expired MUST only delete expired raw points and MUST preserve 3-day-old rollups!
    let _ = store.cleanup_expired(now).await.expect("cleanup_expired");

    let q_old = AggregateQuery {
        query: MetricQuery {
            metric_name: METRIC_CPU.to_string(),
            entity_id: "node-1".to_string(),
            start: old_base - ChronoDuration::hours(1),
            end: old_base + ChronoDuration::hours(1),
            tags: BTreeMap::new(),
            order: Order::Asc,
            limit: 0,
            offset: 0,
        },
        interval: Duration::from_secs(300),
        aggregation: Aggregation::Avg,
        preserve_series: false,
        omit_tags: false,
        bucket_limit: 0,
        bucket_offset: 0,
    };
    let series_after_cleanup = store.series(&q_old, now).await.expect("series after cleanup");
    assert!(
        !series_after_cleanup.is_empty(),
        "P0-1 regression: cleanup_expired wiped 3-day-old rollups!"
    );

    // P0-1 direct delete_before check: even delete_before(now) deletes ONLY raw points
    // and MUST NOT wipe 3-day-old compacted rollups!
    let _ = store
        .delete_before(METRIC_CPU, now)
        .await
        .expect("delete_before");
    let raw_after_delete_before = store
        .query(&MetricQuery {
            metric_name: METRIC_CPU.to_string(),
            entity_id: "node-1".to_string(),
            start: now - ChronoDuration::hours(1),
            end: now,
            tags: BTreeMap::new(),
            order: Order::Asc,
            limit: 0,
            offset: 0,
        })
        .await
        .expect("query raw after delete_before");
    assert!(
        raw_after_delete_before.is_empty(),
        "expected raw points before now to be deleted by delete_before"
    );
    let series_after_delete_before = store
        .series(&q_old, now)
        .await
        .expect("series after delete_before");
    assert!(
        !series_after_delete_before.is_empty(),
        "P0-1 regression: delete_before wiped rollups!"
    );

    // Verify watermark exists before metric-wide delete_series
    let count_watermarks = || -> i64 {
        let conn = Connection::open(&dsn).expect("open sqlite");
        conn.query_row(
            "SELECT COUNT(*) FROM metric_compaction_watermarks WHERE metric_name = ?1",
            params![METRIC_CPU],
            |r| r.get(0),
        )
        .expect("count watermarks")
    };
    assert_eq!(count_watermarks(), 1, "expected compaction watermark");

    // srv-7 P1-8: metric-wide delete_series (empty entity_id & tags) must remove compaction watermark
    store
        .delete_series(&MetricQuery {
            metric_name: METRIC_CPU.to_string(),
            entity_id: String::new(),
            start: Utc.timestamp_opt(0, 0).unwrap(),
            end: now + ChronoDuration::days(1),
            tags: BTreeMap::new(),
            order: Order::Asc,
            limit: 0,
            offset: 0,
        })
        .await
        .expect("metric-wide delete_series");
    assert_eq!(
        count_watermarks(),
        0,
        "srv-7 P1-8: metric-wide delete_series did not delete compaction_watermarks"
    );
    let series_after_wipe = store.series(&q_old, now).await.expect("series after wipe");
    assert!(series_after_wipe.is_empty(), "expected rollups cleared by delete_series");

    // srv-7 P1-2: retention_days == 0 must wipe raw + rollups + watermarks on cleanup_expired
    store.write_batch(&pts).await.expect("re-write points");
    let _ = store.compact_metric(METRIC_CPU, now).await.expect("re-compact");
    assert_eq!(count_watermarks(), 1);
    store
        .set_metric_retention(METRIC_CPU, 0)
        .await
        .expect("set retention 0");
    let _ = store
        .cleanup_expired(now)
        .await
        .expect("cleanup_expired retention=0");
    let series_after_zero = store
        .series(&q_old, now)
        .await
        .expect("series after retention=0");
    assert!(
        series_after_zero.is_empty(),
        "srv-7 P1-2: retention_days=0 did not wipe rollups"
    );
    assert_eq!(
        count_watermarks(),
        0,
        "srv-7 P1-2: retention_days=0 did not clear watermarks"
    );
}

#[test]
fn test_srv6_tags_hash_go_html_escaping_parity() {
    let mut tags = BTreeMap::new();
    tags.insert("k".to_string(), "<tag>&\u{2028}\u{2029}>".to_string());
    let encoded = encode_string_map(&tags);
    let expected_go_json = r#"{"k":"\u003ctag\u003e\u0026\u2028\u2029\u003e"}"#;
    assert_eq!(encoded, expected_go_json);

    let (hash, json_out) = tags_fingerprint(&tags);
    assert_eq!(json_out, expected_go_json);
    let expected_hash = hex::encode(Sha256::digest(expected_go_json.as_bytes()));
    assert_eq!(hash, expected_hash);
}

#[tokio::test]
async fn test_srv2_81_indexes_public_info_retention_and_backup_restore_guards() {
    let env = TestEnvAudit::new().await;

    // srv-2 P1-1: verify all 81 newly added GORM-named indexes exist in sqlite_master
    let expected_indexes = [
        // Main schema (56)
        "idx_load_notification_states_notification_id",
        "idx_load_notification_states_client",
        "idx_load_notification_states_last_evaluated_at",
        "idx_load_notification_states_recovery_pending",
        "idx_offline_notifications_client",
        "idx_traffic_report_notifications_client",
        "idx_traffic_calibration_adjustments_calibration_id",
        "idx_traffic_calibration_adjustments_client",
        "idx_traffic_calibration_adjustments_cycle",
        "idx_traffic_calibration_adjustments_day",
        "idx_traffic_calibration_adjustments_created_at",
        "idx_ping_tasks_name",
        "idx_return_route_events_client",
        "idx_return_route_events_carrier",
        "idx_return_route_events_region",
        "idx_return_route_events_expected_line",
        "idx_return_route_events_kind",
        "idx_return_route_events_to_line",
        "idx_billing_price_versions_fx_snapshot_id",
        "idx_billing_price_versions_effective_from",
        "idx_billing_price_versions_effective_to",
        "idx_billing_fx_snapshots_fetched_at",
        "idx_billing_entries_type",
        "idx_billing_entries_day",
        "idx_billing_entries_occurred_at",
        "idx_billing_entries_original_currency",
        "idx_billing_entries_fx_snapshot_id",
        "idx_billing_entries_price_version_id",
        "idx_billing_entries_reversal_of",
        "idx_billing_entries_source_ref",
        "idx_mcp_leases_owner_user_uuid",
        "idx_mcp_leases_owner_login_session_hash",
        "idx_mcp_leases_o_auth_client_id",
        "idx_mcp_leases_token_family_id",
        "idx_mcp_leases_status",
        "idx_mcp_leases_expires_at",
        "idx_mcp_tokens_kind",
        "idx_mcp_tokens_family_id",
        "idx_mcp_tokens_lease_id",
        "idx_mcp_tokens_client_id",
        "idx_mcp_tokens_expires_at",
        "idx_mcp_authorization_requests_client_id",
        "idx_mcp_authorization_requests_owner_user_uuid",
        "idx_mcp_authorization_requests_status",
        "idx_mcp_operations_lease_id",
        "idx_mcp_operations_agent_uuid",
        "idx_mcp_operations_idempotency_key",
        "idx_mcp_operations_state",
        "idx_scheduled_execs_owner_user_uuid",
        "idx_scheduled_execs_enabled",
        "idx_scheduled_execs_next_run_at",
        "idx_scheduled_execs_sort_order",
        "idx_scheduled_exec_runs_schedule_id",
        "idx_scheduled_exec_runs_task_id",
        "idx_scheduled_exec_runs_started_at",
        "idx_protection_bans_expires_at",
        // Nodemgt schema (25)
        "idx_nodemgt_inbounds_sort_index",
        "idx_nodemgt_outbounds_node_uuid",
        "idx_nodemgt_routes_node_uuid",
        "idx_nodemgt_forward_landings_chain_id",
        "idx_nodemgt_forward_landings_landing_inbound_id",
        "idx_nodemgt_forward_links_chain_id",
        "idx_nodemgt_forward_links_outbound_id",
        "idx_nodemgt_forward_links_route_id",
        "idx_nodemgt_grants_user_id",
        "idx_nodemgt_grants_inbound_id",
        "idx_nodemgt_node_users_node_uuid",
        "idx_nodemgt_node_users_shared_pool_id",
        "idx_nodemgt_credentials_user_id",
        "idx_nodemgt_assignments_user_id",
        "idx_nodemgt_assignments_plan_id",
        "idx_nodemgt_quota_ledger_user_id",
        "idx_nodemgt_subscriptions_user_id",
        "idx_nodemgt_subscriptions_token_hash",
        "idx_nodemgt_subscription_template_bindings_template_id",
        "idx_nodemgt_user_extra_links_user_id",
        "idx_nodemgt_user_extra_links_sort_index",
        "idx_nodemgt_certs_node_uuid",
        "idx_nodemgt_certs_root_cert_id",
        "idx_nodemgt_control_commands_node_uuid",
        "idx_nodemgt_user_ips_node_uuid",
    ];
    assert_eq!(expected_indexes.len(), 81);
    let existing_indexes: HashSet<String> = env
        .state
        .db
        .with_conn(|conn| {
            let mut stmt = conn.prepare("SELECT name FROM sqlite_master WHERE type = 'index'")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            let mut out = HashSet::new();
            for r in rows {
                out.insert(r?);
            }
            Ok(out)
        })
        .expect("query indexes");
    for idx in expected_indexes {
        assert!(
            existing_indexes.contains(idx),
            "srv-2 P1-1: missing expected index {idx}"
        );
    }

    // srv-2 P1-2: public:getPublicSettings and common:getPublicInfo reflect metric store retention
    env.state
        .metrics
        .require_store()
        .expect("metric store")
        .set_metric_retention(METRIC_CPU, 14)
        .await
        .expect("update cpu retention");
    let app = env.router();
    let (status, resp) = rpc_call(&app, None, "public:getPublicSettings", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    let result = resp.get("result").expect("result");
    assert_eq!(result.get("record_enabled").and_then(Value::as_bool), Some(true));
    assert_eq!(
        result.get("record_preserve_time").and_then(Value::as_i64),
        Some(14 * 24),
        "srv-2 P1-2: public:getPublicSettings did not reflect updated metric retention (got {result})"
    );
    let (status2, resp2) = rpc_call(&app, None, "common:getPublicInfo", json!({})).await;
    assert_eq!(status2, StatusCode::OK);
    assert_eq!(
        resp2
            .get("result")
            .and_then(|r| r.get("record_preserve_time"))
            .and_then(Value::as_i64),
        Some(14 * 24)
    );

    // srv-2 P1-3, srv-10 F-02, srv-10 F-03, srv-1 P1-3: backup restore secret check, custom DB alignment, rollback, relocate_directory
    let restore_root = TempDir::new().expect("restore tempdir");
    let data_dir = restore_root.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    fs::write(data_dir.join("original.txt"), b"before-restore").unwrap();

    // Prepare a valid SQLite DB with an enc:v1: encrypted 2FA secret under key_a
    let src_dir = restore_root.path().join("src");
    fs::create_dir_all(&src_dir).unwrap();
    let key_a_path = src_dir.join("key_a");
    std::env::set_var("LITE_INSTANCE_KEY_FILE", &key_a_path);
    instancekey::reload();
    let enc_2fa = secretcrypt::encrypt("JBSWY3DPEHPK3PXP").expect("encrypt 2fa");
    assert!(enc_2fa.starts_with("enc:v1:"));
    let key_a_bytes = fs::read(&key_a_path).expect("read key_a");
    let src_db_path = src_dir.join("lite.db");
    {
        let src_db = DbCore::open(&src_db_path, &src_dir).expect("open src db");
        src_db
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO users (uuid, username, passwd, two_factor) VALUES ('u1', 'admin', 'hash', ?1)",
                    params![enc_2fa],
                )?;
                Ok(())
            })
            .expect("insert user");
    }

    // Create a different key_b
    let key_b_path = src_dir.join("key_b");
    std::env::set_var("LITE_INSTANCE_KEY_FILE", &key_b_path);
    instancekey::reload();
    let _ = secretcrypt::encrypt("trigger-key-b-init").expect("init key_b");
    let key_b_bytes = fs::read(&key_b_path).expect("read key_b");
    assert_ne!(key_a_bytes, key_b_bytes);

    // Helper to build a backup zip containing lite.db + given key bytes + markup
    let write_zip = |zip_path: &Path, key_bytes: &[u8]| {
        let f = File::create(zip_path).unwrap();
        let mut w = ZipWriter::new(f);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        w.start_file("lite.db", opts).unwrap();
        w.write_all(&fs::read(&src_db_path).unwrap()).unwrap();
        w.start_file("lite-instance.key", opts).unwrap();
        w.write_all(key_bytes).unwrap();
        w.start_file("lite-backup-markup", opts).unwrap();
        w.write_all(b"markup").unwrap();
        w.finish().unwrap();
    };

    // 1. Wrong instance key MUST fail pre-swap validation (srv-2 P1-3)
    write_zip(&data_dir.join("backup.zip"), &key_b_bytes);
    let wrong_err = backup::apply_pending_backup_restore(&data_dir)
        .expect_err("wrong instance key must be rejected");
    assert!(
        wrong_err.contains("backup instance key does not match the restored database"),
        "unexpected error for wrong key: {wrong_err}"
    );
    assert!(data_dir.join("original.txt").exists(), "original data must remain intact on failed validation");

    // 2. Matching instance key + custom configured DB path (srv-10 F-02)
    write_zip(&data_dir.join("backup.zip"), &key_a_bytes);
    let custom_db = data_dir.join("custom-main.db");
    let applied = backup::apply_pending_backup_restore_for_db(&data_dir, Some(&custom_db))
        .expect("valid backup restore should succeed");
    assert!(applied);
    assert!(
        custom_db.exists(),
        "srv-10 F-02: expected lite.db aligned to custom-main.db"
    );
    assert!(!data_dir.join("lite.db").exists());
    assert!(backup::has_pending_restore(&data_dir));

    // 3. Explicit rollback_pending_restore restores original data_dir (srv-1 P1-3)
    let rolled = backup::rollback_pending_restore(&data_dir).expect("rollback pending restore");
    assert!(rolled);
    assert!(!backup::has_pending_restore(&data_dir));
    assert_eq!(
        fs::read_to_string(data_dir.join("original.txt")).unwrap(),
        "before-restore"
    );

    // 4. relocate_directory fallback when destination directory already exists (srv-10 F-03)
    let rel_src = restore_root.path().join("rel_src");
    let rel_dst = restore_root.path().join("rel_dst");
    fs::create_dir_all(rel_src.join("nested")).unwrap();
    fs::write(rel_src.join("nested").join("f.txt"), b"hello-relocate").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("f.txt", rel_src.join("nested").join("link.txt")).unwrap();
    fs::create_dir_all(&rel_dst).unwrap();
    fs::write(rel_dst.join("existing.txt"), b"keep").unwrap(); // non-empty dst forces fs::rename EEXIST/ENOTEMPTY fallback
    backup::relocate_directory(&rel_src, &rel_dst).expect("relocate_directory fallback");
    assert_eq!(
        fs::read_to_string(rel_dst.join("nested").join("f.txt")).unwrap(),
        "hello-relocate"
    );
    #[cfg(unix)]
    assert_eq!(
        fs::read_link(rel_dst.join("nested").join("link.txt")).unwrap(),
        Path::new("f.txt")
    );

    // Restore env var to original test key
    std::env::set_var("LITE_INSTANCE_KEY_FILE", env.dir.path().join("lite-instance.key"));
    instancekey::reload();
}

#[tokio::test]
async fn test_srv3_passkey_8_cose_algs_and_cross_origin_rejected() {
    let env = TestEnvAudit::new().await;
    let app = env.router();
    let cookie = env.login_admin(&app).await;

    // Request passkey registration options
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/admin/account/passkeys/register/options")
        .header(header::HOST, "localhost")
        .header(header::ORIGIN, "http://localhost")
        .header(header::COOKIE, format!("session_token={cookie}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"name": "audit-key", "password": "AdminPass123"}).to_string(),
        ))
        .unwrap();
    let (status, _, bytes) = send_req(&app, req).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "register options failed: {}",
        String::from_utf8_lossy(&bytes)
    );
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    let data = body.get("data").unwrap();
    let ceremony_id = data
        .get("ceremony_id")
        .and_then(Value::as_str)
        .expect("ceremony_id");
    let challenge = data
        .get("publicKey")
        .and_then(|p| p.get("challenge"))
        .and_then(Value::as_str)
        .expect("challenge");
    let algs: Vec<i64> = data
        .get("publicKey")
        .and_then(|p| p.get("pubKeyCredParams"))
        .and_then(Value::as_array)
        .expect("pubKeyCredParams")
        .iter()
        .filter_map(|item| item.get("alg").and_then(Value::as_i64))
        .collect();
    assert_eq!(
        algs,
        vec![-7, -35, -36, -257, -258, -259, -37, -38, -39, -8],
        "srv-3 P1-1: expected all 10 supported COSE algorithms"
    );

    // srv-3 P1-2: clientDataJSON with crossOrigin: true MUST be rejected
    let client_data = json!({
        "type": "webauthn.create",
        "challenge": challenge,
        "origin": "http://localhost",
        "crossOrigin": true
    })
    .to_string();
    let verify_payload = json!({
        "ceremony_id": ceremony_id,
        "credential": {
            "id": URL_SAFE_NO_PAD.encode(b"cred-1"),
            "rawId": URL_SAFE_NO_PAD.encode(b"cred-1"),
            "type": "public-key",
            "response": {
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data.as_bytes()),
                "attestationObject": URL_SAFE_NO_PAD.encode(b"dummy")
            }
        }
    });
    let verify_req = Request::builder()
        .method(Method::POST)
        .uri("/api/admin/account/passkeys/register/verify")
        .header(header::HOST, "localhost")
        .header(header::ORIGIN, "http://localhost")
        .header(header::COOKIE, format!("session_token={cookie}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(verify_payload.to_string()))
        .unwrap();
    let (v_status, _, v_bytes) = send_req(&app, verify_req).await;
    let v_text = String::from_utf8_lossy(&v_bytes);
    assert_ne!(v_status, StatusCode::OK, "crossOrigin=true must be rejected");
    assert!(
        v_text.to_ascii_lowercase().contains("cross-origin"),
        "expected cross-origin rejection error, got ({v_status}): {v_text}"
    );
}

#[tokio::test]
async fn test_srv4_jsonrpc_unknown_method_data_and_positional_params() {
    let env = TestEnvAudit::new().await;
    let (uuid, _) = env.state.clients.create_client("pos-node").expect("client");
    let app = env.router();
    let cookie = env.login_admin(&app).await;

    // srv-4 P1-1: unknown method must return message="method not found" and data=<method>
    let (status, resp) = rpc_call(&app, None, "public:missing", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    let err = resp.get("error").expect("error object");
    assert_eq!(err.get("code").and_then(Value::as_i64), Some(-32601));
    assert_eq!(
        err.get("message").and_then(Value::as_str),
        Some("method not found")
    );
    assert_eq!(
        err.get("data").and_then(Value::as_str),
        Some("public:missing")
    );
    let (_, resp_admin) = rpc_call(&app, Some(&cookie), "admin:missing", json!({})).await;
    assert_eq!(
        resp_admin
            .get("error")
            .and_then(|e| e.get("data"))
            .and_then(Value::as_str),
        Some("admin:missing")
    );

    // srv-4 P1-2: positional array params for rpc.methods, rpc.help, common:getNodes, admin:getClient
    let (_, methods_true) = rpc_call(&app, None, "rpc.methods", json!([true])).await;
    let m_true: Vec<&str> = methods_true
        .get("result")
        .and_then(Value::as_array)
        .expect("rpc.methods([true]) array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        m_true.contains(&"rpc.ping"),
        "rpc.methods([true]) must include internal rpc.* methods"
    );
    let (_, methods_false) = rpc_call(&app, None, "rpc.methods", json!([false])).await;
    let m_false: Vec<&str> = methods_false
        .get("result")
        .and_then(Value::as_array)
        .expect("rpc.methods([false]) array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        !m_false.contains(&"rpc.ping"),
        "rpc.methods([false]) must omit internal rpc.* methods"
    );

    let (_, help_resp) = rpc_call(&app, None, "rpc.help", json!(["rpc.ping"])).await;
    assert!(
        help_resp.get("error").is_none(),
        "rpc.help([\"rpc.ping\"]) failed: {help_resp}"
    );

    let (_, nodes_resp) = rpc_call(&app, None, "common:getNodes", json!([uuid.clone()])).await;
    assert!(
        nodes_resp.get("error").is_none(),
        "common:getNodes([uuid]) failed: {nodes_resp}"
    );
    assert_eq!(
        nodes_resp
            .get("result")
            .and_then(|r| r.get("uuid"))
            .and_then(Value::as_str),
        Some(uuid.as_str())
    );

    let (_, client_resp) = rpc_call(&app, Some(&cookie), "admin:getClient", json!([uuid.clone()])).await;
    assert!(
        client_resp.get("error").is_none(),
        "admin:getClient([uuid]) failed: {client_resp}"
    );
    assert_eq!(
        client_resp
            .get("result")
            .and_then(|r| r.get("uuid"))
            .and_then(Value::as_str),
        Some(uuid.as_str())
    );
}

#[tokio::test]
async fn test_srv5_wait_v2_events_no_missed_wakeup() {
    let env = TestEnvAudit::new().await;
    let hub = Arc::clone(&env.state.agent_hub);
    let started = Instant::now();
    for i in 0..25u64 {
        let uuid = format!("agent-race-{i}");
        let hub_tx = Arc::clone(&hub);
        let uuid_tx = uuid.clone();
        let waiter = tokio::spawn({
            let hub_rx = Arc::clone(&hub);
            let uuid_rx = uuid.clone();
            async move {
                hub_rx
                    .wait_v2_events(&uuid_rx, &[], Duration::from_secs(5), false)
                    .await
            }
        });
        let producer = tokio::spawn(async move {
            tokio::task::yield_now().await;
            hub_tx.enqueue_v2_event(&uuid_tx, "ping", json!({"seq": i}), false);
        });
        producer.await.unwrap();
        let events = waiter.await.unwrap();
        assert_eq!(events.len(), 1, "expected immediate event delivery on iter {i}");
    }
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "missed wakeup detected: 25 iterations took {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn test_srv8_stop_report_batcher_drains_inflight_reports() {
    let env = TestEnvAudit::new().await;
    let (uuid, _) = env.state.clients.create_client("drain-node").expect("client");
    let now = Utc::now();

    for i in 0..10 {
        let mut r = v2::Report::default();
        r.uuid = uuid.clone();
        r.updated_at = now - ChronoDuration::seconds(20 - i);
        r.cpu.usage = 15.0 + i as f64;
        env.state
            .metrics
            .write_report(r)
            .await
            .expect("enqueue report");
    }

    // Stop batcher immediately: MUST drain all queued + in-flight reports without dropping any
    env.state
        .metrics
        .stop_report_batcher()
        .await
        .expect("stop_report_batcher");

    let pts = env
        .state
        .metrics
        .require_store()
        .expect("store")
        .query(&MetricQuery {
            metric_name: METRIC_CPU.to_string(),
            entity_id: uuid,
            start: now - ChronoDuration::minutes(5),
            end: now + ChronoDuration::minutes(1),
            tags: BTreeMap::new(),
            order: Order::Asc,
            limit: 0,
            offset: 0,
        })
        .await
        .expect("query cpu points");
    assert_eq!(
        pts.len(),
        10,
        "srv-8-2: stop_report_batcher dropped reports before flushing (persisted {})",
        pts.len()
    );
}

#[test]
fn test_srv9_upload_128mib_limit_and_unix_permissions() {
    let dir = TempDir::new().expect("tempdir");
    let store = UploadStore::new(dir.path().join(".uploading"));

    // 110 MiB (> old 64 MiB limit, <= new 128 MiB limit) must succeed
    let session = store
        .init("admin", Purpose::Theme, "big-theme.zip", 110 * 1024 * 1024)
        .expect("110 MiB theme upload should be allowed");

    // 128 MiB + 1 must fail
    match store.init("admin", Purpose::Theme, "huge-theme.zip", 128 * 1024 * 1024 + 1) {
        Err(UploadError::BadRequest(msg)) => assert!(msg.contains("size must be between")),
        other => panic!("expected BadRequest for >128 MiB theme, got {other:?}"),
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let root_mode = fs::metadata(dir.path().join(".uploading"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let dir_mode = fs::metadata(&session.directory)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let meta_mode = fs::metadata(session.directory.join("upload.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(root_mode, 0o700, "upload root dir must be 0700");
        assert_eq!(dir_mode, 0o700, "upload session dir must be 0700");
        assert_eq!(meta_mode, 0o600, "upload.json must be 0600");
    }
    let _ = session;
}

#[tokio::test]
async fn test_srv10_theme_navigation_and_selfupdate_guards() {
    let env = TestEnvAudit::new().await;

    // Default theme = lite-theme -> /server/{uuid} and ?ping_task=7
    let nav = public_ui::active_theme_navigation(&env.state.db.data_dir, &env.state.config);
    assert_eq!(nav.server_detail_url("abc-123", 0), "/server/abc-123");
    assert_eq!(nav.server_detail_url("abc-123", 7), "/server/abc-123?ping_task=7");
    assert_eq!(nav.server_detail_url("a/b_c~1.2", 0), "/server/a%2Fb_c~1.2");

    // Legacy default theme -> /instance/{uuid} (never /nodes/{uuid})
    assert_eq!(
        public_ui::bundled_theme_navigation("default").server_detail_url("abc-123", 7),
        "/instance/abc-123"
    );

    // Custom theme manifest override
    let theme_dir = env.state.db.data_dir.join("theme").join("custom-nav");
    fs::create_dir_all(&theme_dir).unwrap();
    fs::write(
        theme_dir.join(public_ui::THEME_MANIFEST_FILE),
        json!({
            "navigation": {
                "server_detail": "/host/{uuid}",
                "ping_task_parameter": "task"
            }
        })
        .to_string(),
    )
    .unwrap();
    env.state
        .config
        .set(config::THEME_KEY, &"custom-nav")
        .unwrap();
    let custom_nav = public_ui::active_theme_navigation(&env.state.db.data_dir, &env.state.config);
    assert_eq!(custom_nav.server_detail_url("abc-123", 9), "/host/abc-123?task=9");

    // srv-10 F-04: active listen URL derivation & non-loopback rejection
    assert_eq!(
        selfupdate::local_health_url_for(Some("127.0.0.1:9090")).unwrap(),
        "http://127.0.0.1:9090/api/version"
    );
    assert_eq!(
        selfupdate::local_health_url_for(Some(":8080")).unwrap(),
        "http://127.0.0.1:8080/api/version"
    );
    assert!(
        selfupdate::local_health_url_for(Some("192.168.1.10:8080")).is_err(),
        "non-loopback listen addr must be rejected"
    );

    // srv-10 F-05: configured DB path containment check
    let data_root = env.dir.path().join("data");
    assert!(selfupdate::configured_database_within(
        &data_root.join("custom.db"),
        &data_root,
        env.dir.path()
    ));
    assert!(!selfupdate::configured_database_within(
        &env.dir.path().join("outside.db"),
        &data_root,
        env.dir.path()
    ));
}

#[test]
fn test_srv12_auditlog_all_151_keys_present() {
    let keys = [
        "audit.avatar_remove", "audit.avatar_update", "audit.billing_ip", "audit.billing_once",
        "audit.billing_reset", "audit.billing_void", "audit.bool_off", "audit.bool_on",
        "audit.client_create", "audit.client_delete", "audit.client_edit", "audit.client_token_rotate",
        "audit.client_token_view", "audit.clipboard_batch_delete", "audit.clipboard_create", "audit.clipboard_delete",
        "audit.clipboard_update", "audit.cloudflare_start", "audit.cloudflare_stop", "audit.cloudflare_token_remove",
        "audit.dashboard_update", "audit.database_reclaim", "audit.database_reclaim_error", "audit.deployment_save",
        "audit.event_fail", "audit.event_ok", "audit.favicon_restore", "audit.favicon_upload",
        "audit.firewall_adopt", "audit.firewall_install", "audit.firewall_save", "audit.geoip_update",
        "audit.https_reload", "audit.https_reuse_root", "audit.https_update", "audit.login_oauth",
        "audit.login_passkey", "audit.login_password", "audit.logout", "audit.mcp_approve",
        "audit.mcp_approve_long", "audit.mcp_deny", "audit.mcp_terminal_close", "audit.mcp_terminal_open",
        "audit.mcp_update", "audit.message_fail", "audit.message_ok", "audit.metric_cancel_migration",
        "audit.metric_definition", "audit.metric_init_fail", "audit.metric_oneshot_fail", "audit.metric_start_migration",
        "audit.metric_startup_fail", "audit.mmdb_dir", "audit.mmdb_download", "audit.mmdb_init",
        "audit.nodemgt_action", "audit.nodemgt_assign", "audit.nodemgt_cert_auto_renew", "audit.nodemgt_cert_bind_file",
        "audit.nodemgt_cert_delete", "audit.nodemgt_cert_deploy_root", "audit.nodemgt_cert_issue", "audit.nodemgt_chain_delete",
        "audit.nodemgt_chain_upsert", "audit.nodemgt_credential_issue", "audit.nodemgt_credential_revoke", "audit.nodemgt_credential_rotate",
        "audit.nodemgt_disable", "audit.nodemgt_inbound_delete", "audit.nodemgt_inbound_reorder", "audit.nodemgt_inbound_upsert",
        "audit.nodemgt_modify", "audit.nodemgt_node_upsert", "audit.nodemgt_outbound_delete", "audit.nodemgt_outbound_upsert",
        "audit.nodemgt_plan_apply", "audit.nodemgt_plan_delete", "audit.nodemgt_plan_upsert", "audit.nodemgt_renew",
        "audit.nodemgt_root_cert_auto_renew", "audit.nodemgt_root_cert_delete", "audit.nodemgt_root_cert_issue", "audit.nodemgt_route_delete",
        "audit.nodemgt_route_upsert", "audit.nodemgt_settings_set", "audit.nodemgt_subscription_delete", "audit.nodemgt_subscription_upsert",
        "audit.nodemgt_template_bind", "audit.nodemgt_template_delete", "audit.nodemgt_template_upsert", "audit.nodemgt_topup",
        "audit.nodemgt_unassign", "audit.nodemgt_user_clear_ips", "audit.nodemgt_user_delete", "audit.nodemgt_user_set_status",
        "audit.nodemgt_user_upsert", "audit.oauth_init_fail", "audit.oidc_load_fail", "audit.order_clients",
        "audit.passkey_add", "audit.passkey_remove", "audit.ping_latency_default", "audit.ping_loss_add",
        "audit.ping_loss_add_batch", "audit.ping_loss_default", "audit.ping_loss_delete", "audit.ping_loss_delete_batch",
        "audit.ping_loss_edit", "audit.ping_loss_edit_batch", "audit.protection_group", "audit.protection_group_delete",
        "audit.protection_save", "audit.protection_unban", "audit.protection_upgrade", "audit.records_clear",
        "audit.records_clear_all", "audit.remote_close", "audit.remote_file", "audit.remote_open",
        "audit.remote_request", "audit.renewal_fail", "audit.renewal_ok", "audit.scheduled_exec_delete",
        "audit.scheduled_exec_run", "audit.scheduled_exec_save", "audit.scheduled_exec_stop", "audit.secret_clear",
        "audit.secret_replace", "audit.secret_set", "audit.self_update", "audit.server_fatal",
        "audit.server_shutdown", "audit.session_delete", "audit.session_delete_all", "audit.sso_bind",
        "audit.sso_passkey", "audit.terminal_task", "audit.text_update", "audit.theme_auto_update_fail",
        "audit.theme_auto_update_interval", "audit.theme_auto_update_off", "audit.theme_auto_update_on", "audit.theme_auto_update_run",
        "audit.theme_update_all", "audit.theme_update_all_fail", "audit.traffic_calibrate", "audit.user_update",
        "audit.value_change", "audit.visitor", "audit.xterm_update",
    ];
    assert_eq!(keys.len(), 151);
    for k in keys {
        assert!(auditlog::has_phrase_template(k), "missing auditlog phrase key {k}");
    }
    assert!(!auditlog::has_phrase_template("audit.does_not_exist"));
}

#[test]
fn test_srv16_sub_share_link_exact_case_and_first_value() {
    let link = "vless://11111111-1111-1111-1111-111111111111@example.com:443?SNI=wrong.example&sni=first.example&sni=second.example&alpn=h2&alpn=http/1.1&type=ws&TYPE=grpc#n1";
    let node = sub::node_from_share_link(link).expect("parse vless link");
    assert_eq!(node.sni, "first.example");
    assert_eq!(node.alpn, "h2");
    assert_eq!(node.transport_type, "ws");
}

#[tokio::test]
async fn test_srv17_nodes_remaining_value_ping_filter_distributions_and_dashboard_tz() {
    let env = TestEnvAudit::new().await;
    let (uuid, _) = env.state.clients.create_client("billed-node").expect("client");
    let now = Utc::now();
    let future_exp = (now + ChronoDuration::days(15)).to_rfc3339();
    let app = env.router();
    let cookie = env.login_admin(&app).await;
    let (_, edit_resp) = rpc_call(
        &app,
        Some(&cookie),
        "admin:editClient",
        json!({
            "uuid": uuid,
            "price": 30.0,
            "billing_cycle": 30,
            "currency": "$",
            "expired_at": future_exp
        }),
    )
    .await;
    assert!(
        edit_resp.get("error").is_none(),
        "admin:editClient failed: {edit_resp}"
    );

    // srv-17 P1-1: common:getNodes includes remaining_value and remaining_value_currency
    let (_, nodes_resp) = rpc_call(&app, None, "common:getNodes", json!({"uuid": uuid})).await;
    let node = nodes_resp.get("result").expect("node result");
    let rem: f64 = node
        .get("remaining_value")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or_else(|| panic!("expected string remaining_value in {node}"));
    assert!(rem > 10.0 && rem <= 20.0, "expected ~15 remaining value, got {rem}");
    assert_eq!(
        node.get("remaining_value_currency").and_then(Value::as_str),
        Some("USD")
    );

    // srv-17 P1-2: public:queryMetrics MUST drop ping points when ping_tasks is empty / task unassigned
    let store = env.state.metrics.require_store().expect("store");
    let mut tags999 = BTreeMap::new();
    tags999.insert("task_id".to_string(), "999".to_string());
    store
        .write_batch(&[Point::new(
            METRIC_PING_LATENCY,
            &uuid,
            now - ChronoDuration::minutes(2),
            25.0,
        )
        .with_tags(tags999)])
        .await
        .expect("write ping 999");

    let (_, qm_resp) = rpc_call(
        &app,
        None,
        "public:queryMetrics",
        json!({
            "uuid": uuid,
            "metrics": ["ping.latency_ms"],
            "hours": 1
        }),
    )
    .await;
    let series_arr = qm_resp
        .get("result")
        .and_then(|r| r.get("series"))
        .and_then(Value::as_array)
        .expect("series array");
    assert!(
        series_arr.is_empty(),
        "srv-17 P1-2: public:queryMetrics leaked unassigned ping task 999 when ping_tasks is empty: {series_arr:?}"
    );

    // srv-17 P1-3: whole-window ping_task_distributions (P50/P99/StdDev) ignoring loss (-1.0)
    let mut tags1 = BTreeMap::new();
    tags1.insert("task_id".to_string(), "1".to_string());
    let samples = [10.0, 20.0, 30.0, 40.0, 50.0, -1.0];
    let pts: Vec<Point> = samples
        .iter()
        .enumerate()
        .map(|(idx, &v)| {
            Point::new(
                METRIC_PING_LATENCY,
                &uuid,
                now - ChronoDuration::seconds(60 - idx as i64 * 5),
                v,
            )
            .with_tags(tags1.clone())
        })
        .collect();
    store.write_batch(&pts).await.expect("write ping 1");

    let dists = store
        .ping_task_distributions(&uuid, now - ChronoDuration::minutes(5), now, now)
        .await
        .expect("ping_task_distributions");
    let d1 = dists.get("1").expect("task 1 distribution");
    assert!(d1.ok, "expected valid distribution");
    assert!((d1.p50 - 30.0).abs() < 0.01, "expected p50=30.0, got {}", d1.p50);
    assert!((d1.p99 - 49.6).abs() < 0.1, "expected p99=49.6, got {}", d1.p99);
    // Population stddev of [10,20,30,40,50] = sqrt(200) ~= 14.1421
    assert!(
        (d1.stddev - 200.0_f64.sqrt()).abs() < 0.05,
        "expected stddev~14.142, got {}",
        d1.stddev
    );

    // srv-17 P1-4: timezone helper honors configured non-Beijing dashboard timezone
    let ny = timeutil::parse_timezone("America/New_York");
    let sh = timeutil::parse_timezone("Asia/Shanghai");
    // 2026-06-15 02:00 UTC is 2026-06-15 10:00 in Shanghai, but 2026-06-14 22:00 in New York!
    let t1 = Utc.with_ymd_and_hms(2026, 6, 15, 2, 0, 0).unwrap();
    let t2 = Utc.with_ymd_and_hms(2026, 6, 15, 6, 0, 0).unwrap();
    assert!(timeutil::same_day_in(sh, t1, t2));
    assert!(!timeutil::same_day_in(ny, t1, t2));
}

#[tokio::test]
async fn test_srv20_return_route_unknown_state_and_probing_exclusion() {
    let env = TestEnvAudit::new().await;
    let (uuid, _) = env.state.clients.create_client("rr-node").expect("client");

    let mut task = ReturnRouteTask {
        id: 0,
        name: "ct-test".to_string(),
        client: uuid.clone(),
        client_info: None,
        carrier: "telecom".to_string(),
        region: "shanghai".to_string(),
        target: "202.96.209.133".to_string(),
        ip_version: 4,
        expected_line: "CN2 GIA".to_string(),
        protocol: "icmp".to_string(),
        interval: 600,
        switch_confirm: 2,
        recovery_confirm: 2,
        cooldown: 300,
        notify: false,
        notify_recovery: false,
        mainland_reachability_enabled: false,
        mainland_reachability_notify: false,
        mainland_reachability_recovery_notify: false,
        mainland_reachability_ping_task_id: None,
        enabled: true,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    let (task_id, _) = env
        .state
        .return_route
        .add_task(&mut task)
        .await
        .expect("add return route task");

    // Seed healthy status in DB
    let now_s = Utc::now().to_rfc3339();
    env.state
        .db
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO return_route_statuses (task_id, state, current_line, last_checked_at, updated_at)
                 VALUES (?1, 'healthy', 'CN2 GIA', ?2, ?2)",
                params![task_id as i64, now_s],
            )?;
            Ok(())
        })
        .expect("seed status");

    // "unknown" must be accepted; invented "abnormal" must be rejected
    let q_unknown = ReturnRouteTaskQuery {
        state: "unknown".to_string(),
        ..Default::default()
    };
    assert!(env.state.return_route.query_tasks(q_unknown).is_ok());
    let q_abnormal = ReturnRouteTaskQuery {
        state: "abnormal".to_string(),
        ..Default::default()
    };
    assert!(env.state.return_route.query_tasks(q_abnormal).is_err());

    // While probing is active, task must match "probing" and NOT "healthy"
    env.state.return_route.start_probe(task_id);
    let healthy_page = env
        .state
        .return_route
        .query_tasks(ReturnRouteTaskQuery {
            state: "healthy".to_string(),
            ..Default::default()
        })
        .expect("query healthy");
    assert_eq!(healthy_page.total, 0, "probing task must be excluded from healthy");

    let probing_page = env
        .state
        .return_route
        .query_tasks(ReturnRouteTaskQuery {
            state: "probing".to_string(),
            ..Default::default()
        })
        .expect("query probing");
    assert_eq!(probing_page.total, 1, "probing task must be matched by state=probing");
}

#[tokio::test]
async fn test_srv1_router_and_install_router_access_log_layer() {
    let env = TestEnvAudit::new().await;
    let app = env.router();
    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .method(Method::GET)
            .uri("/api/version")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let ctrl = InstallController::new(Arc::clone(&env.state));
    let install_app = build_install_router(Arc::clone(&env.state), ctrl);
    let (istatus, _, _) = send_req(
        &install_app,
        Request::builder()
            .method(Method::GET)
            .uri("/")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(istatus, StatusCode::TEMPORARY_REDIRECT);
}
