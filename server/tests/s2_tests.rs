use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use chrono::{Duration as ChronoDuration, Utc};
use flate2::write::GzEncoder;
use flate2::Compression;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;
use zip::ZipArchive;

use lite_plus_server::database::config;
use lite_plus_server::database::dbcore::DbCore;
use lite_plus_server::database::metricstore::{
    default_rollup_policy, infer_driver_from_dsn, METRIC_CPU, METRIC_PING_LATENCY, METRIC_PING_LOSS,
};
use lite_plus_server::metric::sql_backend::{normalize_mysql_url, normalize_postgres_url};
use lite_plus_server::metric::tdigest::decode_stored_tdigest;
use lite_plus_server::metric::{
    AggregateQuery, Aggregation, Config as MetricConfig, Definition, Driver, MetricStore,
    MetricType, Order, Point, Query as MetricQuery, TDigest,
};
use lite_plus_server::utils::geoip::get_region_unicode_emoji;
use lite_plus_server::utils::httpsserver::{normalize_settings, parse_certificate_pair, HttpsSettings};
use lite_plus_server::utils::instancekey;
use lite_plus_server::utils::selfupdate::{
    parse_loopback_health_url, run_helper_transaction, validate_helper_config, HelperConfig,
};
use lite_plus_server::web::backup;
use lite_plus_server::web::install::InstallController;
use lite_plus_server::web::mjpeg::{format_time_with_offset, render_frame_jpeg, TtfFont};
use lite_plus_server::web::router::{build_install_router, build_router};
use lite_plus_server::web::state::AppState;

fn env_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

struct TestEnvS2 {
    _env_guard: tokio::sync::MutexGuard<'static, ()>,
    dir: TempDir,
    state: Arc<AppState>,
}

impl TestEnvS2 {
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
) -> Value {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri("/api/rpc2")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, format!("session_token={c}"));
    }
    let req = builder
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": method,
                "params": params,
            })
            .to_string(),
        ))
        .unwrap();
    let (status, _, body) = send_req(app, req).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "rpc {method} HTTP error: {}",
        String::from_utf8_lossy(&body)
    );
    serde_json::from_slice(&body).expect("valid rpc json")
}

#[tokio::test]
async fn test_v9_metric_engine_codec_compaction_virtual_loss_and_guard() {
    // 1. TDigest round-trip (TD/TU/TZ)
    let mut td = TDigest::new(100.0);
    for i in 1..=200 {
        td.add(i as f64, 1.0);
    }
    let bytes = td.encode();
    let mut restored = TDigest::decode(&bytes).expect("tdigest decode");
    let p50 = restored.quantile(0.5);
    let p99 = restored.quantile(0.99);
    assert!((p50 - 100.5).abs() < 3.0, "p50={p50}");
    assert!((p99 - 198.5).abs() < 4.0, "p99={p99}");

    // 2. Reject non-empty SQLite metrics DB with user_version < 9
    let dir = TempDir::new().expect("tempdir");
    let legacy_path = dir.path().join("legacy_v8.db");
    {
        let conn = rusqlite::Connection::open(&legacy_path).expect("open legacy");
        conn.execute_batch(
            "PRAGMA user_version = 8;
             CREATE TABLE metric_definitions (name TEXT PRIMARY KEY);",
        )
        .expect("init v8");
    }
    let mut legacy_cfg = MetricConfig::default_sqlite(legacy_path.to_string_lossy().to_string());
    legacy_cfg.rollup_policy = default_rollup_policy();
    let err = match MetricStore::open(legacy_cfg).await {
        Ok(_) => panic!("must reject v8 schema"),
        Err(e) => e,
    };
    assert!(
        err.contains("schema version") || err.contains("V9") || err.contains("9"),
        "unexpected v8 error: {err}"
    );

    // 3. Open fresh V9 store, write raw points, seal blocks, compact into rollups, query virtual ping.loss
    let v9_path = dir.path().join("metrics_v9.db");
    let mut cfg = MetricConfig::default_sqlite(v9_path.to_string_lossy().to_string());
    cfg.rollup_policy = default_rollup_policy();
    let store = MetricStore::open(cfg).await.expect("open v9 store");
    store
        .upsert_metric(Definition {
            name: METRIC_CPU.to_string(),
            r#type: MetricType::Gauge,
            unit: "%".to_string(),
            description: String::new(),
            retention_days: 7,
            metadata: BTreeMap::new(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        })
        .await
        .expect("upsert cpu");
    store
        .upsert_metric(Definition {
            name: METRIC_PING_LATENCY.to_string(),
            r#type: MetricType::Gauge,
            unit: "ms".to_string(),
            description: String::new(),
            retention_days: 7,
            metadata: BTreeMap::new(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        })
        .await
        .expect("upsert ping");

    let now = Utc::now();
    // Write points 30 minutes ago (older than 15m raw_retention so compact_metric rolls them into 1m tier)
    let base = now - ChronoDuration::minutes(30);
    let mut pts = Vec::new();
    for i in 0..20 {
        let ts = base + ChronoDuration::seconds(i * 15);
        pts.push(Point::new(METRIC_CPU, "node-1", ts, 20.0 + i as f64));
        let mut tags = BTreeMap::new();
        tags.insert("task_id".to_string(), "42".to_string());
        // 1 in 4 probes lost (-1.0)
        let lat = if i % 4 == 0 { -1.0 } else { 12.0 + i as f64 };
        pts.push(Point::new(METRIC_PING_LATENCY, "node-1", ts, lat).with_tags(tags));
    }
    store.write_batch(&pts).await.expect("write_batch");
    store
        .seal_all_sqlite_blocks()
        .await
        .expect("seal_all_sqlite_blocks");

    let cpu_written = store
        .compact_metric(METRIC_CPU, now)
        .await
        .expect("compact cpu");
    let ping_written = store
        .compact_metric(METRIC_PING_LATENCY, now)
        .await
        .expect("compact ping");
    assert!(cpu_written > 0, "expected compacted cpu rollups");
    assert!(ping_written > 0, "expected compacted ping rollups");

    // Query compacted CPU series
    let cpu_series = store
        .series(
            &AggregateQuery {
                query: MetricQuery {
                    metric_name: METRIC_CPU.to_string(),
                    entity_id: "node-1".to_string(),
                    start: base - ChronoDuration::minutes(2),
                    end: now,
                    tags: BTreeMap::new(),
                    order: Order::Asc,
                    limit: 0,
                    offset: 0,
                },
                aggregation: Aggregation::Avg,
                interval: Duration::from_secs(60),
                preserve_series: true,
                omit_tags: false,
                bucket_limit: 0,
                bucket_offset: 0,
            },
            now,
        )
        .await
        .expect("cpu series");
    assert!(!cpu_series.is_empty(), "expected rolled-up cpu series");

    // Query virtual ping.loss series derived from ping.latency_ms
    let loss_series = store
        .series(
            &AggregateQuery {
                query: MetricQuery {
                    metric_name: METRIC_PING_LOSS.to_string(),
                    entity_id: "node-1".to_string(),
                    start: base - ChronoDuration::minutes(2),
                    end: now,
                    tags: BTreeMap::new(),
                    order: Order::Asc,
                    limit: 0,
                    offset: 0,
                },
                aggregation: Aggregation::Avg,
                interval: Duration::from_secs(60),
                preserve_series: true,
                omit_tags: false,
                bucket_limit: 0,
                bucket_offset: 0,
            },
            now,
        )
        .await
        .expect("virtual ping.loss series");
    assert!(!loss_series.is_empty(), "expected virtual ping.loss buckets");
    let total_loss_ratio: f64 =
        loss_series.iter().map(|p| p.value * p.count as f64).sum::<f64>()
            / loss_series.iter().map(|p| p.count as f64).sum::<f64>();
    assert!(
        (total_loss_ratio - 0.25).abs() < 0.05,
        "expected ~25% loss ratio, got {total_loss_ratio}"
    );

    // Backup SQLite via VACUUM INTO and verify user_version == 9
    let backup_path = dir.path().join("metrics_backup.db");
    store
        .backup_sqlite(&backup_path)
        .await
        .expect("backup_sqlite");
    let bconn = rusqlite::Connection::open(&backup_path).expect("open backup");
    let uv: i64 = bconn
        .query_row("PRAGMA user_version;", [], |r| r.get(0))
        .expect("user_version");
    assert_eq!(uv, 9);

    store.close().await.expect("close store");
}

#[tokio::test]
async fn test_agent_v2_post_gzip_presence_auth_rotation_and_deployment_profile() {
    let env = TestEnvS2::new().await;
    let app = env.router();
    let cookie = env.login_admin(&app).await;

    // Create a client via admin:addClient
    let add_res = rpc_call(&app, Some(&cookie), "admin:addClient", json!({"name": "hk-01"})).await;
    let uuid = add_res["result"]["uuid"].as_str().expect("uuid").to_string();
    let token_v1 = add_res["result"]["token"]
        .as_str()
        .expect("token")
        .to_string();

    // Query parameter ?token= MUST be rejected for Agent v2 routes (Bearer header only)
    let bad_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/clients/v2/rpc?token={token_v1}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"jsonrpc": "2.0", "id": 1, "method": "agent.basicInfo", "params": {"os": "Linux"}})
                .to_string(),
        ))
        .unwrap();
    let (bad_status, _, _) = send_req(&app, bad_req).await;
    assert_eq!(bad_status, StatusCode::UNAUTHORIZED);

    // Rotate client token -> v1 becomes previous_token with 24h grace period
    let rot_res = rpc_call(
        &app,
        Some(&cookie),
        "admin:rotateClientToken",
        json!({"uuid": uuid}),
    )
    .await;
    let token_v2 = rot_res["result"]["token"]
        .as_str()
        .expect("rotated token")
        .to_string();
    assert_ne!(token_v1, token_v2);

    // Grace period: v1 still works for POST /api/clients/v2/rpc
    let basic_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "agent.basicInfo",
        "params": {
            "info": {
                "os": "Debian 12",
                "arch": "amd64",
                "cpu_name": "EPYC 9654",
                "cpu_cores": 4,
                "mem_total": 4_294_967_296i64,
                "disk_total": 42_949_672_960i64,
                "ipv4": "203.0.113.10",
                "version": "0.2.2.2"
            }
        }
    })
    .to_string();
    let req_v1 = Request::builder()
        .method(Method::POST)
        .uri("/api/clients/v2/rpc")
        .header(header::AUTHORIZATION, format!("Bearer {token_v1}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(basic_body))
        .unwrap();
    let (s1, _, b1) = send_req(&app, req_v1).await;
    assert_eq!(s1, StatusCode::OK, "v1 grace auth failed: {}", String::from_utf8_lossy(&b1));

    // Active v2 token connects with gzip-compressed agent.report -> auto-clears previous_token!
    let report_json = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "agent.report",
        "params": {
            "report": {
                "cpu": {"usage": 37.5},
                "ram": {"total": 4_294_967_296i64, "used": 1_073_741_824i64},
                "swap": {"total": 0, "used": 0},
                "load": {"load1": 0.42, "load5": 0.35, "load15": 0.28},
                "disk": {"total": 42_949_672_960i64, "used": 10_737_418_240i64},
                "network": {"up": 12345, "down": 67890, "totalUp": 1_000_000, "totalDown": 2_000_000},
                "connections": {"tcp": 18, "udp": 3},
                "uptime": 86400,
                "process": 112,
                "updated_at": Utc::now()
            }
        }
    })
    .to_string();
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(report_json.as_bytes()).unwrap();
    let gz_bytes = gz.finish().unwrap();

    let req_v2 = Request::builder()
        .method(Method::POST)
        .uri("/api/clients/v2/rpc")
        .header(header::AUTHORIZATION, format!("Bearer {token_v2}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_ENCODING, "gzip")
        .body(Body::from(gz_bytes))
        .unwrap();
    let (s2, _, b2) = send_req(&app, req_v2).await;
    assert_eq!(s2, StatusCode::OK, "v2 gzip report failed: {}", String::from_utf8_lossy(&b2));

    // Verify v1 previous_token was automatically revoked once v2 connected
    let req_v1_after = Request::builder()
        .method(Method::POST)
        .uri("/api/clients/v2/rpc")
        .header(header::AUTHORIZATION, format!("Bearer {token_v1}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"jsonrpc": "2.0", "id": 3, "method": "agent.pull", "params": {"timeout_ms": 10}})
                .to_string(),
        ))
        .unwrap();
    let (s1_after, _, _) = send_req(&app, req_v1_after).await;
    assert_eq!(
        s1_after,
        StatusCode::UNAUTHORIZED,
        "previous_token must be cleared after active token connects"
    );

    // Flush batched reports into SQLite V9 metric store
    env.state
        .metrics
        .flush_report_batch()
        .await
        .expect("flush batch");

    // Verify presence and live status via common:getNodesLatestStatus & public:getRecordsByUUID
    let latest_res = rpc_call(
        &app,
        None,
        "common:getNodesLatestStatus",
        json!({"uuid": uuid}),
    )
    .await;
    assert_eq!(latest_res["result"]["online"], json!(true));
    assert_eq!(latest_res["result"]["cpu"], json!(37.5));
    assert_eq!(latest_res["result"]["net_total_up"], json!(1_000_000));

    let load_res = rpc_call(
        &app,
        None,
        "public:getRecordsByUUID",
        json!({"uuid": uuid, "load_type": "cpu", "hours": "1"}),
    )
    .await;
    assert!(
        load_res["result"]["count"].as_u64().unwrap_or(0) >= 1,
        "expected persisted load records: {load_res}"
    );

    // Save deployment profile -> dispatch agent.config -> pull via agent.pull -> ack via agent.configResult
    let save_prof = rpc_call(
        &app,
        Some(&cookie),
        "admin:saveClientDeploymentProfile",
        json!({
            "uuid": uuid,
            "profile": {
                "platform": "linux",
                "enable_interval": true,
                "interval": 5.0,
                "enable_month_rotate": true,
                "month_rotate": 1
            }
        }),
    )
    .await;
    assert_eq!(save_prof["result"]["runtime_changed"], json!(true));
    let rev = save_prof["result"]["delivery_state"]["revision"]
        .as_u64()
        .expect("revision");
    assert!(rev >= 1);

    // Pull queued agent.config event
    let pull_req = Request::builder()
        .method(Method::POST)
        .uri("/api/clients/v2/rpc")
        .header(header::AUTHORIZATION, format!("Bearer {token_v2}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "agent.pull",
                "params": {"timeout_ms": 50, "limit": 10}
            })
            .to_string(),
        ))
        .unwrap();
    let (sp, _, bp) = send_req(&app, pull_req).await;
    assert_eq!(sp, StatusCode::OK);
    let pull_val: Value = serde_json::from_slice(&bp).unwrap();
    let events = pull_val["result"]["events"].as_array().expect("events");
    let cfg_ev = events
        .iter()
        .find(|e| e["method"] == "agent.config")
        .expect("expected agent.config event in pull");
    assert_eq!(cfg_ev["params"]["revision"], json!(rev));

    let ev_id = cfg_ev["id"].as_str().unwrap_or("").to_string();

    // Report config applied via agent.configResult
    let cfg_res_req = Request::builder()
        .method(Method::POST)
        .uri("/api/clients/v2/rpc")
        .header(header::AUTHORIZATION, format!("Bearer {token_v2}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "agent.configResult",
                "params": {"revision": rev, "event_id": ev_id, "status": "applied"}
            })
            .to_string(),
        ))
        .unwrap();
    let (sc, _, _) = send_req(&app, cfg_res_req).await;
    assert_eq!(sc, StatusCode::OK);

    let prof_after = rpc_call(
        &app,
        Some(&cookie),
        "admin:getClientDeploymentProfile",
        json!({"uuid": uuid}),
    )
    .await;
    assert_eq!(
        prof_after["result"]["delivery_state"]["status"],
        json!("applied")
    );

    // Hidden client filtering: mark hidden -> guest cannot see it, admin still can
    let edit_hidden = rpc_call(
        &app,
        Some(&cookie),
        "admin:editClient",
        json!({"uuid": uuid, "hidden": true}),
    )
    .await;
    assert!(edit_hidden.get("error").is_none());

    let guest_nodes = rpc_call(&app, None, "common:getNodes", json!({})).await;
    assert!(guest_nodes["result"].get(&uuid).is_none());
    let admin_nodes = rpc_call(&app, Some(&cookie), "common:getNodes", json!({})).await;
    assert!(admin_nodes["result"].get(&uuid).is_some());
}

#[tokio::test]
async fn test_traffic_calibration_dashboard_mjpeg_and_ops_rpc() {
    let env = TestEnvS2::new().await;
    let app = env.router();
    let cookie = env.login_admin(&app).await;

    let add_res = rpc_call(&app, Some(&cookie), "admin:addClient", json!({"name": "jp-01"})).await;
    let uuid = add_res["result"]["uuid"].as_str().unwrap().to_string();
    let token = add_res["result"]["token"].as_str().unwrap().to_string();

    // Configure traffic reset day + price so calibration & dashboard traffic ranking activate
    let edit_res = rpc_call(
        &app,
        Some(&cookie),
        "admin:editClient",
        json!({
            "uuid": uuid,
            "traffic_reset_day": 1,
            "traffic_limit": 100_000_000_000i64,
            "traffic_limit_type": "sum",
            "price": 10.0
        }),
    )
    .await;
    assert!(edit_res.get("error").is_none(), "edit failed: {edit_res}");

    // Send 2 reports so delta traffic > 0
    for (i, (up, down)) in [(10_000_000i64, 20_000_000i64), (15_000_000, 30_000_000)]
        .into_iter()
        .enumerate()
    {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/clients/v2/rpc")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "jsonrpc": "2.0",
                    "id": i + 1,
                    "method": "agent.report",
                    "params": {
                        "report": {
                            "cpu": {"usage": 25.0},
                            "ram": {"total": 2_000_000_000i64, "used": 500_000_000i64},
                            "disk": {"total": 20_000_000_000i64, "used": 5_000_000_000i64},
                            "network": {"up": 1000, "down": 2000, "totalUp": up, "totalDown": down},
                            "connections": {"tcp": 5, "udp": 1},
                            "uptime": 100 + i as i64 * 10,
                            "process": 40,
                            "updated_at": Utc::now() - ChronoDuration::seconds((1 - i as i64) * 5)
                        }
                    }
                })
                .to_string(),
            ))
            .unwrap();
        let (st, _, _) = send_req(&app, req).await;
        assert_eq!(st, StatusCode::OK);
    }
    env.state.metrics.flush_report_batch().await.expect("flush");

    // Calibrate current cycle via REST /api/admin/client/{uuid}/traffic-calibration
    let cal_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/admin/client/{uuid}/traffic-calibration"))
        .header(header::COOKIE, format!("session_token={cookie}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"target_up": 50_000_000i64, "target_down": 80_000_000i64}).to_string(),
        ))
        .unwrap();
    let (cal_status, _, cal_body) = send_req(&app, cal_req).await;
    assert_eq!(
        cal_status,
        StatusCode::OK,
        "calibration failed: {}",
        String::from_utf8_lossy(&cal_body)
    );
    let cal_val: Value = serde_json::from_slice(&cal_body).unwrap();
    assert_eq!(cal_val["data"]["snapshot"]["effective"]["up"], json!(50_000_000));
    assert_eq!(cal_val["data"]["snapshot"]["effective"]["down"], json!(80_000_000));

    // Verify calibrated overlay appears in common:getNodesLatestStatus
    let latest = rpc_call(
        &app,
        Some(&cookie),
        "common:getNodesLatestStatus",
        json!({"uuid": uuid}),
    )
    .await;
    assert_eq!(latest["result"]["net_total_up"], json!(50_000_000));
    assert_eq!(latest["result"]["net_total_down"], json!(80_000_000));

    // Dashboard & Charts & Traffic Daily & Traffic Day
    let dash = rpc_call(&app, Some(&cookie), "admin:getDashboard", json!({})).await;
    assert_eq!(dash["result"]["servers"]["total"], json!(1));
    assert_eq!(dash["result"]["servers"]["online"], json!(1));
    assert_eq!(dash["result"]["database"]["monitoring"]["driver"], json!("sqlite"));

    let charts = rpc_call(&app, Some(&cookie), "admin:getDashboardCharts", json!({})).await;
    assert_eq!(charts["result"]["traffic"]["period_days"], json!(30));
    assert!(charts["result"]["traffic"]["today_up"].as_i64().unwrap() >= 50_000_000);

    let client_daily = rpc_call(
        &app,
        Some(&cookie),
        "admin:getClientTrafficDaily",
        json!({"uuid": uuid}),
    )
    .await;
    assert_eq!(client_daily["result"]["daily"].as_array().unwrap().len(), 30);

    let today_str = lite_plus_server::utils::timeutil::format_beijing_date(Utc::now());
    let day_res = rpc_call(
        &app,
        Some(&cookie),
        "admin:getDashboardTrafficDay",
        json!({"day": today_str}),
    )
    .await;
    assert_eq!(day_res["result"]["day"], json!(today_str));

    // Database size + vacuum + metric defs + migration status + cloudflared + self-update
    let db_size = rpc_call(&app, Some(&cookie), "admin:getDatabaseSize", json!({})).await;
    assert!(db_size["result"]["local_total"].as_i64().unwrap_or(0) > 0);
    let vacuum = rpc_call(&app, Some(&cookie), "admin:vacuumDatabase", json!({})).await;
    assert_eq!(vacuum["result"]["all_succeeded"], json!(true));

    let defs = rpc_call(&app, Some(&cookie), "admin:listMetricDefinitions", json!({})).await;
    assert!(defs["result"].as_array().unwrap().len() >= 10);

    let upd_def = rpc_call(
        &app,
        Some(&cookie),
        "admin:updateMetricDefinition",
        json!({"name": "cpu.usage", "retention_days": 14}),
    )
    .await;
    assert_eq!(upd_def["result"]["retention_days"], json!(14));

    let mig = rpc_call(&app, Some(&cookie), "admin:getMetricMigrationStatus", json!({})).await;
    assert_eq!(mig["result"]["status"], json!("idle"));

    let cf = rpc_call(&app, Some(&cookie), "admin:getCloudflaredStatus", json!({})).await;
    assert_eq!(cf["result"]["running"], json!(false));

    let su = rpc_call(&app, Some(&cookie), "admin:getSelfUpdateStatus", json!({})).await;
    assert!(su["result"]["deployment"].is_string());

    // MJPEG stream (no ?once=1): read the first multipart --frame directly from the stream
    let mjpeg_req = Request::builder()
        .method(Method::GET)
        .uri("/api/mjpeg_live?lang=zh_cn&tz_offset=8")
        .body(Body::empty())
        .unwrap();
    let mjpeg_resp = app.clone().oneshot(mjpeg_req).await.expect("mjpeg response");
    assert_eq!(mjpeg_resp.status(), StatusCode::OK);
    let ct = mjpeg_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(ct.contains("multipart/x-mixed-replace"), "ct={ct}");
    let mut mbody = mjpeg_resp.into_body();
    let first_frame = tokio::time::timeout(Duration::from_secs(5), mbody.frame())
        .await
        .expect("mjpeg frame timeout")
        .expect("mjpeg frame some")
        .expect("mjpeg frame ok")
        .into_data()
        .expect("mjpeg frame bytes");
    assert!(
        first_frame.starts_with(b"--frame\r\n")
            && first_frame.windows(2).any(|w| w == [0xFF, 0xD8])
            && first_frame.windows(2).any(|w| w == [0xFF, 0xD9]),
        "expected multipart JPEG SOI/EOI markers in streamed MJPEG first frame"
    );

    // Verify tz_offset is interpreted in hours (GMT+8), matching Go mjpeg.go
    let fixed_utc = chrono::DateTime::parse_from_rfc3339("2026-06-01T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    assert_eq!(
        format_time_with_offset(fixed_utc, Some(8)),
        "2026-06-01 08:00:00 GMT+8"
    );
    assert_eq!(
        format_time_with_offset(fixed_utc, Some(-5)),
        "2026-05-31 19:00:00 GMT-5"
    );
}

#[tokio::test]
async fn test_backup_download_chunked_upload_restore_and_client_delete_cleanup() {
    let env = TestEnvS2::new().await;
    let app = env.router();
    let cookie = env.login_admin(&app).await;

    // Add client + write a metric point so full backup captures both main & metrics DB
    let add_res = rpc_call(
        &app,
        Some(&cookie),
        "admin:addClient",
        json!({"name": "backup-node"}),
    )
    .await;
    let uuid = add_res["result"]["uuid"].as_str().unwrap().to_string();
    let token = add_res["result"]["token"].as_str().unwrap().to_string();
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/clients/v2/rpc")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "agent.report",
                "params": {
                    "report": {
                        "cpu": {"usage": 12.5},
                        "ram": {"total": 1024, "used": 256},
                        "disk": {"total": 4096, "used": 1024},
                        "network": {"up": 10, "down": 20, "totalUp": 100, "totalDown": 200},
                        "uptime": 50,
                        "updated_at": Utc::now()
                    }
                }
            })
            .to_string(),
        ))
        .unwrap();
    let (rs, _, _) = send_req(&app, req).await;
    assert_eq!(rs, StatusCode::OK);
    env.state.metrics.flush_report_batch().await.expect("flush");

    // 1. Download full backup zip & verify contents
    let dl_req = Request::builder()
        .method(Method::GET)
        .uri("/api/admin/download/backup?scope=full")
        .header(header::COOKIE, format!("session_token={cookie}"))
        .body(Body::empty())
        .unwrap();
    let (ds, _, zip_bytes) = send_req(&app, dl_req).await;
    assert_eq!(ds, StatusCode::OK, "download full backup failed");
    {
        let mut archive = ZipArchive::new(Cursor::new(&zip_bytes)).expect("valid backup zip");
        let mut names = Vec::new();
        for i in 0..archive.len() {
            let mut f = archive.by_index(i).unwrap();
            let name = f.name().to_string();
            if name == backup::MARKUP_NAME {
                let mut content = String::new();
                f.read_to_string(&mut content).unwrap();
                assert!(content.contains("Backup Type: full"), "markup={content}");
            }
            names.push(name);
        }
        assert!(names.iter().any(|n| n == backup::MARKUP_NAME));
        assert!(names.iter().any(|n| n == "lite.db"));
        assert!(names.iter().any(|n| n == "metrics.db"));
    }

    // 2. Download config-only backup zip
    let cfg_req = Request::builder()
        .method(Method::GET)
        .uri("/api/admin/download/backup?scope=config")
        .header(header::COOKIE, format!("session_token={cookie}"))
        .body(Body::empty())
        .unwrap();
    let (cs, _, cfg_zip) = send_req(&app, cfg_req).await;
    assert_eq!(cs, StatusCode::OK);
    {
        let mut archive = ZipArchive::new(Cursor::new(&cfg_zip)).expect("valid config zip");
        let mut has_metrics = false;
        for i in 0..archive.len() {
            if archive.by_index(i).unwrap().name() == "metrics.db" {
                has_metrics = true;
            }
        }
        assert!(!has_metrics, "config backup must omit metrics.db");
    }

    // 3. Upload full backup zip via chunked upload (/api/admin/upload/{init,chunk,merge})
    let init_req = Request::builder()
        .method(Method::POST)
        .uri("/api/admin/upload/init")
        .header(header::COOKIE, format!("session_token={cookie}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "purpose": "backup",
                "filename": "restore-test.zip",
                "size": zip_bytes.len()
            })
            .to_string(),
        ))
        .unwrap();
    let (is, _, ib) = send_req(&app, init_req).await;
    assert_eq!(is, StatusCode::OK, "upload init failed: {}", String::from_utf8_lossy(&ib));
    let iv: Value = serde_json::from_slice(&ib).unwrap();
    let upload_id = iv["data"]["upload_id"].as_str().unwrap().to_string();

    let boundary = "----LitePlusTestBoundary7MA4YWxkTrZu0gW";
    let mut mp_body: Vec<u8> = Vec::new();
    mp_body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"upload_id\"\r\n\r\n{upload_id}\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"chunk_index\"\r\n\r\n0\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"chunk_data\"; filename=\"chunk0\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .as_bytes(),
    );
    mp_body.extend_from_slice(&zip_bytes);
    mp_body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

    let chunk_req = Request::builder()
        .method(Method::POST)
        .uri("/api/admin/upload/chunk")
        .header(header::COOKIE, format!("session_token={cookie}"))
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(Body::from(mp_body))
        .unwrap();
    let (chs, _, chb) = send_req(&app, chunk_req).await;
    assert_eq!(chs, StatusCode::OK, "upload chunk failed: {}", String::from_utf8_lossy(&chb));

    let merge_req = Request::builder()
        .method(Method::POST)
        .uri("/api/admin/upload/merge")
        .header(header::COOKIE, format!("session_token={cookie}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({"upload_id": upload_id}).to_string()))
        .unwrap();
    let (ms, _, mb) = send_req(&app, merge_req).await;
    assert_eq!(ms, StatusCode::OK, "upload merge failed: {}", String::from_utf8_lossy(&mb));
    assert!(env.dir.path().join("backup.zip").exists());

    // 4. Test startup apply_pending_backup_restore & commit_pending_restore in a fresh data dir
    let restore_root = TempDir::new().expect("restore tempdir");
    let restore_data = restore_root.path().join("data");
    std::fs::create_dir_all(&restore_data).unwrap();
    let zip_file = restore_root.path().join("src.zip");
    std::fs::write(&zip_file, &zip_bytes).unwrap();
    backup::save_uploaded_backup_from_path(&restore_data, &zip_file, "src.zip")
        .expect("stage backup");
    let applied = backup::apply_pending_backup_restore(&restore_data)
        .expect("apply pending restore");
    assert!(applied);
    assert!(backup::has_pending_restore(&restore_data));
    let restored_db = Arc::new(
        DbCore::open(restore_data.join("lite.db"), &restore_data)
            .expect("open restored db"),
    );
    let restored_state = AppState::initialize(restored_db).expect("init restored state");
    backup::commit_pending_restore(&restore_data, &restored_state.accounts)
        .expect("commit restore");
    assert!(!backup::has_pending_restore(&restore_data));
    let restored_client = restored_state
        .clients
        .get_client_by_uuid(&uuid)
        .expect("query client")
        .expect("restored client should exist");
    assert_eq!(restored_client.name, "backup-node");

    // 5. Remove client -> blocks writes, deletes client DB row, runs metric cleanup job
    let rm_res = rpc_call(
        &app,
        Some(&cookie),
        "admin:removeClient",
        json!({"uuid": uuid}),
    )
    .await;
    assert!(rm_res.get("error").is_none());
    assert!(env.state.metrics.entity_writes_blocked(&uuid));
    env.state
        .metrics
        .process_pending_cleanup_jobs()
        .await
        .expect("process cleanup");
    let recs_after = env
        .state
        .metrics
        .get_records_by_client_and_time_for_load_type_max_points(
            &uuid,
            Utc::now() - ChronoDuration::hours(1),
            Utc::now() + ChronoDuration::minutes(1),
            "cpu",
            100,
        )
        .await
        .expect("query after delete");
    assert!(recs_after.is_empty(), "deleted client's metrics must be purged");
}

#[tokio::test]
async fn test_geoip_https_and_metric_dsn_security_guards() {
    // GeoIP Unicode flag helper
    assert_eq!(get_region_unicode_emoji("CN"), "🇨🇳");
    assert_eq!(get_region_unicode_emoji("us"), "🇺🇸");
    assert_eq!(get_region_unicode_emoji("INVALID"), "");

    // HTTPS settings normalization & invalid PEM rejection
    let bad_https = HttpsSettings {
        https_enabled: true,
        https_listen: "not-a-valid-listen".to_string(),
        ..HttpsSettings::default()
    };
    assert!(normalize_settings(bad_https).is_err());
    assert!(parse_certificate_pair(b"not a pem", b"not a key").is_err());

    // admin:editSettings metric_db_dsn security guards
    let env = TestEnvS2::new().await;
    let app = env.router();
    let cookie = env.login_admin(&app).await;

    for bad_dsn in [
        "mysql://u:p@127.0.0.1:3306/db?allowAllFiles=true",
        "../outside.db",
        "./data/%2e%2e/escape.db",
        "./data/lite.db",
        "./data/lite-instance.key",
    ] {
        let res = rpc_call(
            &app,
            Some(&cookie),
            "admin:editSettings",
            json!({"metric_db_dsn": bad_dsn}),
        )
        .await;
        assert!(
            res.get("error").is_some(),
            "expected bad metric_db_dsn {bad_dsn:?} to be rejected, got {res}"
        );
    }

    // API key cannot mutate metric_db_dsn
    env.state
        .config
        .set(config::API_KEY_KEY, &"test-secret-api-key-12345")
        .unwrap();
    let api_req = Request::builder()
        .method(Method::POST)
        .uri("/api/rpc2")
        .header(header::AUTHORIZATION, "Bearer test-secret-api-key-12345")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "admin:editSettings",
                "params": {"metric_db_dsn": "./data/other.db"}
            })
            .to_string(),
        ))
        .unwrap();
    let (status, _, body) = send_req(&app, api_req).await;
    assert_eq!(status, StatusCode::OK);
    let val: Value = serde_json::from_slice(&body).unwrap();
    assert!(
        val.get("error").is_some(),
        "API key must be rejected for metric_db_dsn mutation"
    );
}

fn build_multipart_chunk(upload_id: &str, chunk_index: u64, data: &[u8]) -> (String, Vec<u8>) {
    let boundary = "----LitePlusAuditBoundary998877";
    let mut body = Vec::with_capacity(data.len() + 512);
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"upload_id\"\r\n\r\n{upload_id}\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"chunk_index\"\r\n\r\n{chunk_index}\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"chunk_data\"; filename=\"chunk{chunk_index}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(data);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

/// Build a valid backup ZIP whose compressed size is > 3 MiB (using uncompressible deterministic
/// pseudo-random bytes in a stored entry) to prove Axum's 2 MiB default limit never causes 413.
fn build_large_valid_backup_zip(source_zip: &[u8], min_bytes: usize) -> Vec<u8> {
    let mut reader = ZipArchive::new(Cursor::new(source_zip)).expect("open base backup zip");
    let mut out = Cursor::new(Vec::with_capacity(min_bytes + source_zip.len() + 4096));
    {
        let mut writer = zip::ZipWriter::new(&mut out);
        let stored_opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for i in 0..reader.len() {
            let mut f = reader.by_index(i).unwrap();
            if f.is_dir() {
                continue;
            }
            let mut buf = Vec::new();
            f.read_to_end(&mut buf).unwrap();
            writer.start_file(f.name(), stored_opts).unwrap();
            writer.write_all(&buf).unwrap();
        }
        // Add an uncompressible stored payload under avatars/ so total ZIP > 3 MiB
        let mut pad = vec![0u8; min_bytes];
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        for chunk in pad.chunks_mut(8) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let bytes = x.to_le_bytes();
            for (dst, src) in chunk.iter_mut().zip(bytes.iter()) {
                *dst = *src;
            }
        }
        writer.start_file("avatars/large-pad.bin", stored_opts).unwrap();
        writer.write_all(&pad).unwrap();
        writer.finish().unwrap();
    }
    out.into_inner()
}

/// Build a minimal valid TrueType (.ttf) containing a filled square glyph for '服' (U+670D)
/// and 'A' (U+0041) so CJK TTF parsing + anti-aliased rasterization are exercised offline.
fn build_minimal_cjk_ttf() -> Vec<u8> {
    // 2 glyphs: gid 0 (.notdef empty), gid 1 (filled square mapped to 'A' and '服')
    let mut head = vec![0u8; 54];
    head[0..4].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    head[18..20].copy_from_slice(&1000u16.to_be_bytes()); // unitsPerEm = 1000
    head[50..52].copy_from_slice(&1i16.to_be_bytes()); // indexToLocFormat = 1 (long u32)

    let mut hhea = vec![0u8; 36];
    hhea[0..4].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    hhea[4..6].copy_from_slice(&800i16.to_be_bytes()); // ascent
    hhea[6..8].copy_from_slice(&(-200i16).to_be_bytes()); // descent
    hhea[34..36].copy_from_slice(&2u16.to_be_bytes()); // numberOfHMetrics = 2

    let mut maxp = vec![0u8; 6];
    maxp[0..4].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    maxp[4..6].copy_from_slice(&2u16.to_be_bytes()); // numGlyphs = 2

    let mut hmtx = Vec::new();
    for _ in 0..2 {
        hmtx.extend_from_slice(&1000u16.to_be_bytes()); // advanceWidth = 1000
        hmtx.extend_from_slice(&0i16.to_be_bytes()); // lsb = 0
    }

    // cmap Format 12 mapping 'A' (0x41) -> gid 1, and '服' (0x670D) -> gid 1
    let mut cmap = Vec::new();
    cmap.extend_from_slice(&0u16.to_be_bytes()); // version
    cmap.extend_from_slice(&1u16.to_be_bytes()); // numTables
    cmap.extend_from_slice(&3u16.to_be_bytes()); // platformID = Windows
    cmap.extend_from_slice(&10u16.to_be_bytes()); // encodingID = Unicode full
    cmap.extend_from_slice(&12u32.to_be_bytes()); // subtable offset
    let fmt12_len = 16u32 + 2 * 12;
    cmap.extend_from_slice(&12u16.to_be_bytes()); // format = 12
    cmap.extend_from_slice(&0u16.to_be_bytes()); // reserved
    cmap.extend_from_slice(&fmt12_len.to_be_bytes());
    cmap.extend_from_slice(&0u32.to_be_bytes()); // language
    cmap.extend_from_slice(&2u32.to_be_bytes()); // numGroups = 2
    // Group 1: 'A' -> gid 1
    cmap.extend_from_slice(&0x0041u32.to_be_bytes());
    cmap.extend_from_slice(&0x0041u32.to_be_bytes());
    cmap.extend_from_slice(&1u32.to_be_bytes());
    // Group 2: '服' (U+670D) -> gid 1
    cmap.extend_from_slice(&0x670Du32.to_be_bytes());
    cmap.extend_from_slice(&0x670Du32.to_be_bytes());
    cmap.extend_from_slice(&1u32.to_be_bytes());

    // Simple glyph 1: square (100,100) -> (900,100) -> (900,700) -> (100,700)
    let mut glyf = Vec::new();
    glyf.extend_from_slice(&1i16.to_be_bytes()); // numberOfContours = 1
    glyf.extend_from_slice(&100i16.to_be_bytes()); // xMin
    glyf.extend_from_slice(&100i16.to_be_bytes()); // yMin
    glyf.extend_from_slice(&900i16.to_be_bytes()); // xMax
    glyf.extend_from_slice(&700i16.to_be_bytes()); // yMax
    glyf.extend_from_slice(&3u16.to_be_bytes()); // endPtsOfContours[0] = 3 (4 points)
    glyf.extend_from_slice(&0u16.to_be_bytes()); // instructionLength = 0
    // Flags: 4 on-curve points using 16-bit deltas (0x01)
    glyf.extend_from_slice(&[0x01, 0x01, 0x01, 0x01]);
    // X deltas: +100, +800, 0, -800
    for dx in [100i16, 800, 0, -800] {
        glyf.extend_from_slice(&dx.to_be_bytes());
    }
    // Y deltas: +100, 0, +600, 0
    for dy in [100i16, 0, 600, 0] {
        glyf.extend_from_slice(&dy.to_be_bytes());
    }

    // loca (long): gid0 = [0, 0), gid1 = [0, glyf.len())
    let mut loca = Vec::new();
    loca.extend_from_slice(&0u32.to_be_bytes());
    loca.extend_from_slice(&0u32.to_be_bytes());
    loca.extend_from_slice(&(glyf.len() as u32).to_be_bytes());

    let tables: [([u8; 4], Vec<u8>); 7] = [
        (*b"cmap", cmap),
        (*b"glyf", glyf),
        (*b"head", head),
        (*b"hhea", hhea),
        (*b"hmtx", hmtx),
        (*b"loca", loca),
        (*b"maxp", maxp),
    ];

    let mut out = Vec::new();
    out.extend_from_slice(&0x0001_0000u32.to_be_bytes());
    out.extend_from_slice(&(tables.len() as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());

    let mut offset = 12 + tables.len() * 16;
    for (tag, data) in &tables {
        out.extend_from_slice(tag);
        out.extend_from_slice(&0u32.to_be_bytes()); // checksum
        out.extend_from_slice(&(offset as u32).to_be_bytes());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        offset += (data.len() + 3) & !3;
    }
    for (_, data) in &tables {
        out.extend_from_slice(data);
        while out.len() % 4 != 0 {
            out.push(0);
        }
    }
    out
}

#[tokio::test]
async fn test_p0_large_chunk_upload_and_install_wizard_restore_routes() {
    let env = TestEnvS2::new().await;
    let app = env.router();
    let cookie = env.login_admin(&app).await;

    // Generate a valid backup ZIP then pad it > 3.2 MiB (well over Axum's 2 MiB default limit)
    let dl_req = Request::builder()
        .method(Method::GET)
        .uri("/api/admin/download/backup?scope=config")
        .header(header::COOKIE, format!("session_token={cookie}"))
        .body(Body::empty())
        .unwrap();
    let (ds, dh, base_zip) = send_req(&app, dl_req).await;
    assert_eq!(ds, StatusCode::OK);
    assert!(
        dh.get(header::CONTENT_LENGTH).is_some(),
        "streaming backup download must include Content-Length"
    );
    let large_zip = build_large_valid_backup_zip(&base_zip, 3 * 1024 * 1024 + 256 * 1024);
    assert!(large_zip.len() > 3 * 1024 * 1024);

    // 1. P0-1: Admin chunked upload with a full 5 MiB chunk (>> 2 MiB Axum default) succeeds (no 413!)
    let init_req = Request::builder()
        .method(Method::POST)
        .uri("/api/admin/upload/init")
        .header(header::COOKIE, format!("session_token={cookie}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "purpose": "backup",
                "filename": "large-admin.zip",
                "size": large_zip.len()
            })
            .to_string(),
        ))
        .unwrap();
    let (is, _, ib) = send_req(&app, init_req).await;
    assert_eq!(is, StatusCode::OK);
    let init_json: Value = serde_json::from_slice(&ib).unwrap();
    let upload_id = init_json["data"]["upload_id"].as_str().unwrap().to_string();
    let chunk_size = init_json["data"]["chunk_size"].as_u64().unwrap() as usize;
    assert_eq!(chunk_size, 5 * 1024 * 1024);

    for (idx, piece) in large_zip.chunks(chunk_size).enumerate() {
        let (ct, mp_body) = build_multipart_chunk(&upload_id, idx as u64, piece);
        let chunk_req = Request::builder()
            .method(Method::POST)
            .uri("/api/admin/upload/chunk")
            .header(header::COOKIE, format!("session_token={cookie}"))
            .header(header::CONTENT_TYPE, ct)
            .body(Body::from(mp_body))
            .unwrap();
        let (chs, _, chb) = send_req(&app, chunk_req).await;
        assert_eq!(
            chs,
            StatusCode::OK,
            "expected chunk {idx} ({} bytes) to succeed without 413, got {chs}: {}",
            piece.len(),
            String::from_utf8_lossy(&chb)
        );
    }

    let merge_req = Request::builder()
        .method(Method::POST)
        .uri("/api/admin/upload/merge")
        .header(header::COOKIE, format!("session_token={cookie}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({"upload_id": upload_id}).to_string()))
        .unwrap();
    let (ms, _, mb) = send_req(&app, merge_req).await;
    assert_eq!(ms, StatusCode::OK, "merge failed: {}", String::from_utf8_lossy(&mb));

    // 2. P1-1: Fresh InstallController active upload routes + full 5 MiB chunk + purpose guard + live DSN fail
    let inst_dir = TempDir::new().expect("install dir");
    let inst_db = Arc::new(
        DbCore::open(inst_dir.path().join("lite.db"), inst_dir.path()).expect("open inst db"),
    );
    let inst_state = AppState::initialize(inst_db).expect("init inst state");
    inst_state
        .auto_exit_on_backup_restore
        .store(false, std::sync::atomic::Ordering::Relaxed);
    let ctrl = InstallController::new(Arc::clone(&inst_state));
    let inst_router = build_install_router(Arc::clone(&inst_state), Arc::clone(&ctrl));

    // Inactive install controller must return 404 on upload endpoints
    let inactive_req = Request::builder()
        .method(Method::POST)
        .uri("/api/install/upload/init")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"purpose": "backup", "filename": "x.zip", "size": 100}).to_string(),
        ))
        .unwrap();
    let (in_st, _, _) = send_req(&inst_router, inactive_req).await;
    assert_eq!(in_st, StatusCode::NOT_FOUND);

    ctrl.activate();

    // Non-backup purpose is rejected in install mode
    let bad_purpose = Request::builder()
        .method(Method::POST)
        .uri("/api/install/upload/init")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"purpose": "theme", "filename": "t.zip", "size": 100}).to_string(),
        ))
        .unwrap();
    let (bp_st, _, _) = send_req(&inst_router, bad_purpose).await;
    assert_eq!(bp_st, StatusCode::BAD_REQUEST);

    // Upload >5 MiB backup via /api/install/upload/{init,chunk,merge}
    let inst_init = Request::builder()
        .method(Method::POST)
        .uri("/api/install/upload/init")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "purpose": "backup",
                "filename": "install-restore.zip",
                "size": large_zip.len()
            })
            .to_string(),
        ))
        .unwrap();
    let (iis, _, iib) = send_req(&inst_router, inst_init).await;
    assert_eq!(iis, StatusCode::OK);
    let inst_uid = serde_json::from_slice::<Value>(&iib).unwrap()["data"]["upload_id"]
        .as_str()
        .unwrap()
        .to_string();

    for (idx, piece) in large_zip.chunks(chunk_size).enumerate() {
        let (ict, imp) = build_multipart_chunk(&inst_uid, idx as u64, piece);
        let inst_chunk = Request::builder()
            .method(Method::POST)
            .uri("/api/install/upload/chunk")
            .header(header::CONTENT_TYPE, ict)
            .body(Body::from(imp))
            .unwrap();
        let (ics, _, icb) = send_req(&inst_router, inst_chunk).await;
        assert_eq!(
            ics,
            StatusCode::OK,
            "install chunk {idx} ({} bytes) failed: {}",
            piece.len(),
            String::from_utf8_lossy(&icb)
        );
    }

    let inst_merge = Request::builder()
        .method(Method::POST)
        .uri("/api/install/upload/merge")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({"upload_id": inst_uid}).to_string()))
        .unwrap();
    let (ims, _, imb) = send_req(&inst_router, inst_merge).await;
    assert_eq!(
        ims,
        StatusCode::OK,
        "install merge failed: {}",
        String::from_utf8_lossy(&imb)
    );
    assert!(inst_dir.path().join("backup.zip").exists());

    // Unreachable PostgreSQL DSN in /api/install/complete must fail live ping with HTTP 400
    let bad_pg_install = Request::builder()
        .method(Method::POST)
        .uri("/api/install/complete")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "username": "admin",
                "password": "StrongPassword123",
                "sitename": "Test",
                "description": "",
                "metric_dsn": "postgresql://user:pass@127.0.0.1:1/metrics"
            })
            .to_string(),
        ))
        .unwrap();
    let (pg_st, _, pg_b) = send_req(&inst_router, bad_pg_install).await;
    assert_eq!(pg_st, StatusCode::BAD_REQUEST);
    let pg_txt = String::from_utf8_lossy(&pg_b);
    assert!(
        pg_txt.contains("monitoring database connection failed"),
        "pg_txt={pg_txt}"
    );

    // Canonical driver inference parity
    assert_eq!(
        infer_driver_from_dsn("postgres://u:p@127.0.0.1:5432/m").map(|d| d.as_str()),
        Some("postgresql")
    );
    assert_eq!(
        infer_driver_from_dsn("host=127.0.0.1 dbname=m").map(|d| d.as_str()),
        Some("postgresql")
    );
    assert_eq!(
        infer_driver_from_dsn("sqlite3://./data/metrics.db"),
        Some(Driver::SQLite)
    );
    assert_eq!(
        infer_driver_from_dsn("root:pw@unix(/var/run/mysqld/mysqld.sock)/m"),
        Some(Driver::MySQL)
    );
    assert_eq!(infer_driver_from_dsn("root:pw@/m"), Some(Driver::MySQL));
}

#[tokio::test]
async fn test_p0_v9_multi_round_sealed_rollup_merge_late_points_and_ping_1h() {
    let dir = TempDir::new().expect("v9 multi-round dir");
    let db_path = dir.path().join("metrics_merge.db");
    let mut cfg = MetricConfig::default_sqlite(db_path.to_string_lossy().to_string());
    cfg.rollup_policy = default_rollup_policy();
    let store = MetricStore::open(cfg).await.expect("open v9");

    store
        .upsert_metric(Definition {
            name: METRIC_CPU.to_string(),
            r#type: MetricType::Gauge,
            unit: "%".to_string(),
            description: String::new(),
            retention_days: 30,
            metadata: BTreeMap::new(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        })
        .await
        .unwrap();
    store
        .upsert_metric(Definition {
            name: METRIC_PING_LATENCY.to_string(),
            r#type: MetricType::Gauge,
            unit: "ms".to_string(),
            description: String::new(),
            retention_days: 30,
            metadata: BTreeMap::new(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        })
        .await
        .unwrap();

    // Base aligned to a full hour 2 hours ago so samples fall inside closed 1m and 1h buckets
    let now = Utc::now();
    let hour_base_secs = ((now - ChronoDuration::hours(2)).timestamp() / 3600) * 3600;
    let bucket_ts = chrono::DateTime::from_timestamp(hour_base_secs + 120, 0).unwrap();

    // Round 1: write 2 CPU points and 2 ping points (1 valid=20ms, 1 lost=-1ms) in bucket_ts
    let mut tags = BTreeMap::new();
    tags.insert("task_id".to_string(), "9".to_string());
    let p1 = Point::new(METRIC_PING_LATENCY, "node-merge", bucket_ts, 20.0).with_tags(tags.clone());
    let p2 = Point::new(
        METRIC_PING_LATENCY,
        "node-merge",
        bucket_ts + ChronoDuration::seconds(10),
        -1.0,
    )
    .with_tags(tags.clone());

    store
        .write_batch(&[
            Point::new(METRIC_CPU, "node-merge", bucket_ts, 10.0),
            Point::new(
                METRIC_CPU,
                "node-merge",
                bucket_ts + ChronoDuration::seconds(10),
                30.0,
            ),
            p1,
            p2,
        ])
        .await
        .unwrap();

    // Compact round 1 -> seals into metric_rollup_blocks (and empties metric_rollup_values)
    store.compact_metric(METRIC_CPU, now).await.unwrap();
    store
        .compact_metric(METRIC_PING_LATENCY, now)
        .await
        .unwrap();

    // Verify direct 1h ping rollup block was propagated into SQLite V9 rollup_blocks while 1m tier still owns those samples
    {
        let c = rusqlite::Connection::open(&db_path).unwrap();
        let hour_blocks: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM metric_rollup_blocks WHERE resolution_nano = 3600000000000",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(hour_blocks, 1, "expected 1 direct 1h ping rollup block in V9");
    }
    let hour_agg = store
        .series(
            &AggregateQuery {
                query: MetricQuery {
                    metric_name: METRIC_PING_LATENCY.to_string(),
                    entity_id: "node-merge".to_string(),
                    start: chrono::DateTime::from_timestamp(hour_base_secs, 0).unwrap(),
                    end: chrono::DateTime::from_timestamp(hour_base_secs + 3600, 0).unwrap(),
                    tags: tags.clone(),
                    order: Order::Asc,
                    limit: 0,
                    offset: 0,
                },
                interval: Duration::from_secs(3600),
                aggregation: Aggregation::Avg,
                preserve_series: true,
                omit_tags: false,
                bucket_limit: 0,
                bucket_offset: 0,
            },
            now,
        )
        .await
        .unwrap();
    assert_eq!(hour_agg.len(), 1, "expected 1 direct 1h ping rollup bucket");
    assert_eq!(hour_agg[0].count, 2); // 2 total probes (1 valid 20ms + 1 lost)
    assert!((hour_agg[0].value - 20.0).abs() < 1e-6);

    // Round 2: late-arriving points into the EXACT SAME sealed bucket (older than previous watermark!)
    let p3 = Point::new(
        METRIC_PING_LATENCY,
        "node-merge",
        bucket_ts + ChronoDuration::seconds(20),
        60.0,
    )
    .with_tags(tags.clone());
    let p4 = Point::new(
        METRIC_PING_LATENCY,
        "node-merge",
        bucket_ts + ChronoDuration::seconds(30),
        -1.0,
    )
    .with_tags(tags.clone());

    store
        .write_batch(&[
            Point::new(
                METRIC_CPU,
                "node-merge",
                bucket_ts + ChronoDuration::seconds(20),
                50.0,
            ),
            Point::new(
                METRIC_CPU,
                "node-merge",
                bucket_ts + ChronoDuration::seconds(30),
                70.0,
            ),
            p3,
            p4,
        ])
        .await
        .unwrap();

    // Compact round 2 -> MUST merge into existing sealed V9 block, NOT overwrite!
    store.compact_metric(METRIC_CPU, now).await.unwrap();
    store
        .compact_metric(METRIC_PING_LATENCY, now)
        .await
        .unwrap();

    let cpu_merged = store
        .series(
            &AggregateQuery {
                query: MetricQuery {
                    metric_name: METRIC_CPU.to_string(),
                    entity_id: "node-merge".to_string(),
                    start: bucket_ts - ChronoDuration::minutes(1),
                    end: bucket_ts + ChronoDuration::minutes(2),
                    tags: BTreeMap::new(),
                    order: Order::Asc,
                    limit: 0,
                    offset: 0,
                },
                interval: Duration::from_secs(60),
                aggregation: Aggregation::Avg,
                preserve_series: true,
                omit_tags: false,
                bucket_limit: 0,
                bucket_offset: 0,
            },
            now,
        )
        .await
        .unwrap();
    assert_eq!(cpu_merged.len(), 1);
    assert_eq!(
        cpu_merged[0].count, 4,
        "round 2 must merge with sealed round 1 (2+2=4), not overwrite"
    );
    assert!(
        (cpu_merged[0].value - 40.0).abs() < 1e-6,
        "merged avg of [10,30,50,70] must be 40.0, got {}",
        cpu_merged[0].value
    );

    // Direct 1h ping rollup must also reflect merged counts (2 valid: 20ms & 60ms -> avg 40ms)
    let hour_agg2 = store
        .series(
            &AggregateQuery {
                query: MetricQuery {
                    metric_name: METRIC_PING_LATENCY.to_string(),
                    entity_id: "node-merge".to_string(),
                    start: chrono::DateTime::from_timestamp(hour_base_secs, 0).unwrap(),
                    end: chrono::DateTime::from_timestamp(hour_base_secs + 3600, 0).unwrap(),
                    tags: tags.clone(),
                    order: Order::Asc,
                    limit: 0,
                    offset: 0,
                },
                interval: Duration::from_secs(3600),
                aggregation: Aggregation::Avg,
                preserve_series: true,
                omit_tags: false,
                bucket_limit: 0,
                bucket_offset: 0,
            },
            now,
        )
        .await
        .unwrap();
    assert_eq!(hour_agg2.len(), 1);
    assert_eq!(hour_agg2[0].count, 4); // 4 total probes (2 valid: 20ms & 60ms + 2 lost)
    assert!((hour_agg2[0].value - 40.0).abs() < 1e-6);

    // P1-7: latest_before handles virtual ping.loss from sealed V9 rollup block (last point was -1.0 -> 1.0)
    let latest_loss = store
        .latest_before(METRIC_PING_LOSS, "node-merge", now)
        .await
        .unwrap()
        .expect("expected virtual ping.loss from sealed rollup");
    assert_eq!(latest_loss.metric_name, METRIC_PING_LOSS);
    assert!((latest_loss.value - 1.0).abs() < 1e-6);

    // P1-7: entity_ids honors metric_name, tags, and start/end time range
    let hit_ids = store
        .entity_ids(&MetricQuery {
            metric_name: METRIC_PING_LATENCY.to_string(),
            entity_id: String::new(),
            start: bucket_ts - ChronoDuration::minutes(1),
            end: bucket_ts + ChronoDuration::minutes(2),
            tags: tags.clone(),
            order: Order::Asc,
            limit: 0,
            offset: 0,
        })
        .await
        .unwrap();
    assert_eq!(hit_ids, vec!["node-merge".to_string()]);

    let miss_time = store
        .entity_ids(&MetricQuery {
            metric_name: METRIC_PING_LATENCY.to_string(),
            entity_id: String::new(),
            start: now - ChronoDuration::minutes(5),
            end: now,
            tags: tags.clone(),
            order: Order::Asc,
            limit: 0,
            offset: 0,
        })
        .await
        .unwrap();
    assert!(
        miss_time.is_empty(),
        "entity_ids must exclude series outside start/end window"
    );

    let mut wrong_tags = BTreeMap::new();
    wrong_tags.insert("task_id".to_string(), "999".to_string());
    let miss_tag = store
        .entity_ids(&MetricQuery {
            metric_name: METRIC_PING_LATENCY.to_string(),
            entity_id: String::new(),
            start: bucket_ts - ChronoDuration::minutes(1),
            end: bucket_ts + ChronoDuration::minutes(2),
            tags: wrong_tags,
            order: Order::Asc,
            limit: 0,
            offset: 0,
        })
        .await
        .unwrap();
    assert!(
        miss_tag.is_empty(),
        "entity_ids must filter by tags"
    );

    // P1-A regression: advance time past 1m (48h) and 5m (14d) tier retentions (within 30d 1h
    // retention) to trigger fine -> 5m -> 1h handoff. The 1h ping bucket must REPLACE the direct
    // 1h summary instead of double-counting (count stays 4, NOT 8; avg stays 40ms; loss stays 0.5).
    let handoff_now_5m = now + ChronoDuration::days(3);
    store
        .compact_metric(METRIC_PING_LATENCY, handoff_now_5m)
        .await
        .unwrap();
    let handoff_now_1h = now + ChronoDuration::days(15);
    store
        .compact_metric(METRIC_PING_LATENCY, handoff_now_1h)
        .await
        .unwrap();
    {
        let c = rusqlite::Connection::open(&db_path).unwrap();
        let fine_ping_blocks: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM metric_rollup_blocks b
                 JOIN metric_series s ON s.id = b.series_id
                 WHERE s.metric_name = 'ping.latency_ms' AND b.resolution_nano < 3600000000000",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            fine_ping_blocks, 0,
            "1m and 5m ping blocks must be deleted after handoff to 1h"
        );
        let hour_ping_blocks: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM metric_rollup_blocks b
                 JOIN metric_series s ON s.id = b.series_id
                 WHERE s.metric_name = 'ping.latency_ms' AND b.resolution_nano = 3600000000000",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(hour_ping_blocks, 1, "expected 1 retained 1h ping rollup block");
    }
    let hour_after_handoff = store
        .series(
            &AggregateQuery {
                query: MetricQuery {
                    metric_name: METRIC_PING_LATENCY.to_string(),
                    entity_id: "node-merge".to_string(),
                    start: chrono::DateTime::from_timestamp(hour_base_secs, 0).unwrap(),
                    end: chrono::DateTime::from_timestamp(hour_base_secs + 3600, 0).unwrap(),
                    tags: tags.clone(),
                    order: Order::Asc,
                    limit: 0,
                    offset: 0,
                },
                interval: Duration::from_secs(3600),
                aggregation: Aggregation::Avg,
                preserve_series: true,
                omit_tags: false,
                bucket_limit: 0,
                bucket_offset: 0,
            },
            handoff_now_1h,
        )
        .await
        .unwrap();
    assert_eq!(hour_after_handoff.len(), 1);
    assert_eq!(
        hour_after_handoff[0].count, 4,
        "fine->1h handoff must replace direct 1h ping summary (count=4, not double-counted 8)"
    );
    assert!(
        (hour_after_handoff[0].value - 40.0).abs() < 1e-6,
        "avg after handoff must remain 40.0, got {}",
        hour_after_handoff[0].value
    );
    let loss_after_handoff = store
        .series(
            &AggregateQuery {
                query: MetricQuery {
                    metric_name: METRIC_PING_LOSS.to_string(),
                    entity_id: "node-merge".to_string(),
                    start: chrono::DateTime::from_timestamp(hour_base_secs, 0).unwrap(),
                    end: chrono::DateTime::from_timestamp(hour_base_secs + 3600, 0).unwrap(),
                    tags: tags.clone(),
                    order: Order::Asc,
                    limit: 0,
                    offset: 0,
                },
                interval: Duration::from_secs(3600),
                aggregation: Aggregation::Avg,
                preserve_series: true,
                omit_tags: false,
                bucket_limit: 0,
                bucket_offset: 0,
            },
            handoff_now_1h,
        )
        .await
        .unwrap();
    assert_eq!(loss_after_handoff.len(), 1);
    assert_eq!(loss_after_handoff[0].count, 4);
    assert!((loss_after_handoff[0].value - 0.5).abs() < 1e-6);

    store.close().await.unwrap();
}

#[tokio::test]
async fn test_p0_selfupdate_helper_validation_rollback_and_cleanup() {
    let root = TempDir::new().expect("selfupdate dir");
    let exec_dir = root.path().join("app");
    let data_dir = exec_dir.join("data");
    let update_root = exec_dir.join(".lite-update");
    let job_dir = update_root.join("jobs").join("job001");
    let backup_parent = exec_dir.join("backup");
    let old_snap = backup_parent.join("self-update-20250101-000000-old001");
    let backup_root = backup_parent.join("self-update-20261206-000000-job001");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&job_dir).unwrap();
    std::fs::create_dir_all(old_snap.join("data")).unwrap();
    std::fs::write(old_snap.join("Lite"), b"old-bin").unwrap();

    let cur_exe = exec_dir.join("Lite-Plus");
    let cand_exe = job_dir.join("lite-candidate");
    let cfg_path = job_dir.join("helper.json");
    std::fs::write(&cur_exe, b"v1-binary").unwrap();
    std::fs::write(&cand_exe, b"v2-binary").unwrap();
    std::fs::write(data_dir.join("state.txt"), b"v1-data-clean").unwrap();
    std::fs::write(&cfg_path, b"{}").unwrap();

    let base_cfg = HelperConfig {
        job_id: "job001".to_string(),
        current_executable: cur_exe.to_string_lossy().to_string(),
        candidate_executable: cand_exe.to_string_lossy().to_string(),
        data_dir: data_dir.to_string_lossy().to_string(),
        service: "lite-plus.service".to_string(),
        health_url: "http://127.0.0.1:28777/api/version".to_string(),
        expected_version: "0.2.3".to_string(),
        expected_hash: "abcdef1".to_string(),
        previous_version: "0.2.2".to_string(),
        previous_hash: "1234567".to_string(),
        update_root: update_root.to_string_lossy().to_string(),
        backup_root: backup_root.to_string_lossy().to_string(),
        start_delay: 0,
        health_timeout: 5_000_000_000,
        stable_window: 1_000_000_000,
    };

    // 1. ValidateHelperConfig rejects unsafe paths & non-loopback health URLs
    let mut bad_url = base_cfg.clone();
    bad_url.health_url = "http://example.com:28777/api/version".to_string();
    assert!(validate_helper_config(&mut bad_url).is_err());
    assert!(parse_loopback_health_url("http://127.0.0.1:8080/other", "http").is_err());
    assert!(parse_loopback_health_url("https://[::1]/api/version", "https").is_ok());

    let mut bad_data = base_cfg.clone();
    bad_data.data_dir = root.path().join("outside").to_string_lossy().to_string();
    assert!(validate_helper_config(&mut bad_data).is_err());

    let mut bad_cand = base_cfg.clone();
    bad_cand.candidate_executable = root.path().join("evil-bin").to_string_lossy().to_string();
    assert!(validate_helper_config(&mut bad_cand).is_err());

    // 2. Failed update health check -> full rollback restores BOTH executable AND data_dir
    let data_dir_for_cb = data_dir.clone();
    let health_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hc_start = Arc::clone(&health_calls);
    let hc_check = Arc::clone(&health_calls);
    run_helper_transaction(
        base_cfg.clone(),
        Some(&cfg_path),
        move |action, _svc| {
            if action == "start" && hc_start.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                // Simulate broken v2 mutating data_dir before failing health check
                std::fs::write(data_dir_for_cb.join("state.txt"), b"v2-corrupted").unwrap();
            }
            Ok(())
        },
        move |_url, ver, _hash, _to, _sw| {
            hc_check.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if ver == "0.2.3" {
                Err("v2 crashed".to_string())
            } else {
                // Previous version health check must be invoked after rollback!
                assert_eq!(ver, "0.2.2");
                Ok(())
            }
        },
    )
    .expect("helper transaction should finish cleanly");

    assert_eq!(
        health_calls.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "must health-check both new and rolled-back versions"
    );
    assert_eq!(std::fs::read(&cur_exe).unwrap(), b"v1-binary");
    assert_eq!(
        std::fs::read(data_dir.join("state.txt")).unwrap(),
        b"v1-data-clean",
        "rollback must restore data_dir snapshot"
    );
    assert_eq!(
        std::fs::read(backup_root.join("failed-data").join("state.txt")).unwrap(),
        b"v2-corrupted",
        "failed v2 data must be preserved under backup_root/failed-data"
    );
    assert!(!job_dir.exists(), "job directory must be cleaned up");
    let res_val: Value =
        serde_json::from_slice(&std::fs::read(update_root.join("last-result.json")).unwrap())
            .unwrap();
    assert_eq!(res_val["status"], json!("rolled_back"));
    // Rollback moved backup_root/data back, so old complete snapshot must remain untouched
    assert!(old_snap.exists());

    // 3. Successful update prunes older snapshots while keeping latest complete snapshot
    let job2_dir = update_root.join("jobs").join("job002");
    let backup2 = backup_parent.join("self-update-20261206-000100-job002");
    std::fs::create_dir_all(&job2_dir).unwrap();
    let cand2 = job2_dir.join("lite-candidate");
    let cfg2_path = job2_dir.join("helper.json");
    std::fs::write(&cand2, b"v2-good-binary").unwrap();
    std::fs::write(&cfg2_path, b"{}").unwrap();

    let mut cfg2 = base_cfg;
    cfg2.job_id = "job002".to_string();
    cfg2.candidate_executable = cand2.to_string_lossy().to_string();
    cfg2.backup_root = backup2.to_string_lossy().to_string();
    run_helper_transaction(
        cfg2,
        Some(&cfg2_path),
        |_action, _svc| Ok(()),
        |_url, ver, _hash, _to, _sw| {
            assert_eq!(ver, "0.2.3");
            Ok(())
        },
    )
    .expect("succeeded tx");

    assert_eq!(std::fs::read(&cur_exe).unwrap(), b"v2-good-binary");
    assert!(!job2_dir.exists());
    assert!(backup2.join("Lite").exists() && backup2.join("data").is_dir());
    assert!(
        !old_snap.exists(),
        "older rollback snapshot should be pruned after a new complete snapshot"
    );
}

#[tokio::test]
async fn test_p1_security_bombs_dsn_normalization_ttf_and_p2_reliability() {
    // 1. P1-3: ZIP decompression bomb rejected by real extracted byte cap
    let tmp = TempDir::new().expect("bomb tmp");
    let bomb_zip = tmp.path().join("bomb.zip");
    {
        let f = std::fs::File::create(&bomb_zip).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        zw.start_file("lite-backup-markup", opts).unwrap();
        zw.write_all(b"Backup Type: full\n").unwrap();
        zw.start_file("big.bin", opts).unwrap();
        let zeroes = vec![0u8; 512 * 1024];
        zw.write_all(&zeroes).unwrap();
        zw.finish().unwrap();
    }
    let stage = tmp.path().join("stage");
    let err = backup::extract_and_validate_backup_with_limit(&bomb_zip, &stage, 64 * 1024)
        .expect_err("ZIP bomb exceeding limit must be rejected");
    assert!(err.contains("expands beyond"), "err={err}");

    // 2. P1-7: Zstd T-Digest > 64 MiB bomb rejected without unbounded decode
    let mut zstd_blob = vec![b'T', b'Z', 1u8];
    {
        let mut enc = zstd::stream::Encoder::new(&mut zstd_blob, 1).unwrap();
        let chunk = vec![0u8; 1024 * 1024];
        for _ in 0..65 {
            enc.write_all(&chunk).unwrap();
        }
        enc.finish().unwrap();
    }
    assert!(zstd_blob.len() < 64 * 1024, "compressed bomb should be tiny");
    let td_err = decode_stored_tdigest(&zstd_blob).expect_err("65 MiB zstd bomb must be rejected");
    assert!(td_err.contains("too large"), "td_err={td_err}");

    // 3. P1-4: MySQL & PostgreSQL DSN normalization preserves special characters in passwords
    let mysql_url = normalize_mysql_url(
        "user:p@ss:1/2#3?4%5@tcp(127.0.0.1:3306)/metrics?parseTime=true",
    )
    .expect("mysql url");
    let parsed_my = url::Url::parse(&mysql_url).expect("parse normalized mysql url");
    assert_eq!(parsed_my.username(), "user");
    let dec_my_pass = percent_encoding::percent_decode_str(parsed_my.password().unwrap())
        .decode_utf8()
        .unwrap();
    assert_eq!(dec_my_pass, "p@ss:1/2#3?4%5");
    assert_eq!(parsed_my.path(), "/metrics");

    let unix_my = normalize_mysql_url("root:a@b@unix(/var/run/mysqld/mysqld.sock)/m")
        .expect("mysql unix url");
    let parsed_unix = url::Url::parse(&unix_my).unwrap();
    assert!(parsed_unix
        .query_pairs()
        .any(|(k, v)| k == "socket" && v == "/var/run/mysqld/mysqld.sock"));

    let pg_url = normalize_postgres_url(
        "host=db.local port=5432 user=pguser password='my p@ss #1' dbname=metrics sslmode=require",
    )
    .expect("pg url");
    let parsed_pg = url::Url::parse(&pg_url).expect("parse normalized pg url");
    assert_eq!(parsed_pg.username(), "pguser");
    let dec_pg_pass = percent_encoding::percent_decode_str(parsed_pg.password().unwrap())
        .decode_utf8()
        .unwrap();
    assert_eq!(dec_pg_pass, "my p@ss #1");
    assert_eq!(parsed_pg.path(), "/metrics");
    assert!(parsed_pg
        .query_pairs()
        .any(|(k, v)| k == "sslmode" && v == "require"));

    // 4. P1-2: Pure-Rust TrueType CJK glyph parsing & rasterization into MJPEG frame
    let ttf_bytes = build_minimal_cjk_ttf();
    let font = TtfFont::parse(ttf_bytes.clone()).expect("parse synthetic CJK TTF");
    assert_eq!(font.glyph_id('服'), 1);
    assert_eq!(font.glyph_id('A'), 1);

    let env = TestEnvS2::new().await;
    std::fs::write(env.dir.path().join("font.ttf"), &ttf_bytes).unwrap();
    let app = env.router();
    let cookie = env.login_admin(&app).await;
    let add_zh = rpc_call(
        &app,
        Some(&cookie),
        "admin:addClient",
        json!({"name": "服务器节点A"}),
    )
    .await;
    let zh_uuid = add_zh["result"]["uuid"].as_str().unwrap().to_string();
    let zh_jpeg = render_frame_jpeg(&env.state, "zh_cn", Some(8));
    assert!(zh_jpeg.starts_with(&[0xFF, 0xD8]) && zh_jpeg.len() > 2000);

    // 5. P2-2: Clients optimistic lock matches Go GORM timestamp formatting (+00:00 space-separated)
    env.state
        .db
        .with_conn(|conn| {
            conn.execute(
                "UPDATE clients SET expired_at = ?1 WHERE uuid = ?2",
                rusqlite::params!["2026-12-01 00:00:00+00:00", &zh_uuid],
            )?;
            Ok(())
        })
        .unwrap();
    let match_dt = chrono::DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let new_dt = match_dt + ChronoDuration::days(30);
    let mut upd = serde_json::Map::new();
    upd.insert("uuid".to_string(), json!(zh_uuid));
    upd.insert(
        "_match_expired_at".to_string(),
        json!(match_dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
    );
    upd.insert(
        "expired_at".to_string(),
        json!(new_dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
    );
    env.state
        .clients
        .save_client_for_dispatch(upd)
        .expect("optimistic renew should succeed across Go GORM timestamp formatting");
    let updated_client = env
        .state
        .clients
        .get_client_by_uuid(&zh_uuid)
        .unwrap()
        .unwrap();
    assert_eq!(updated_client.expired_at, Some(new_dt));

    // 6. P2-7: Dashboard sections filter and detail_url decoration
    let dash_servers_only = rpc_call(
        &app,
        Some(&cookie),
        "admin:getDashboard",
        json!({"sections": "servers"}),
    )
    .await;
    assert_eq!(dash_servers_only["result"]["servers"]["total"], json!(1));
    assert!(dash_servers_only["result"]["database"].is_null());

    let charts_none = rpc_call(
        &app,
        Some(&cookie),
        "admin:getDashboardCharts",
        json!({"sections": "latency"}),
    )
    .await;
    assert_eq!(
        charts_none["result"]["traffic"]["daily"].as_array().unwrap().len(),
        0
    );
}
