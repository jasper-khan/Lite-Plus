use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::routing::{any, get};
use axum::Router;
use chrono::{Duration as ChronoDuration, Utc};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt;

use lite_plus_server::database::billing::{
    self, convert_micros, format_amount_micros, multiply_ratio, normalize_currency,
    parse_amount_micros,
};
use lite_plus_server::database::dbcore::{format_db_time, DbCore};
use lite_plus_server::database::models::PingRecord;
use lite_plus_server::database::return_route::rules::{
    classify_return_route_signatures_with_rules, ReturnRouteRuleManager, ReturnRouteSignature,
};
use lite_plus_server::protocol::v2;
use lite_plus_server::utils::instancekey;
use lite_plus_server::utils::message_sender::{EventMessage, EVENT_OFFLINE, KIND_OFFLINE};
use lite_plus_server::utils::renewal;
use lite_plus_server::web::router::build_router;
use lite_plus_server::web::state::AppState;

fn env_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

struct TestEnvS3 {
    _env_guard: tokio::sync::MutexGuard<'static, ()>,
    _dir: TempDir,
    state: Arc<AppState>,
}

impl TestEnvS3 {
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
            _dir: dir,
            state,
        }
    }

    fn router(&self) -> Router {
        build_router(Arc::clone(&self.state))
    }

    async fn login_admin(&self, app: &Router) -> String {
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
    app: &Router,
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

async fn rpc_call(app: &Router, cookie: Option<&str>, method: &str, params: Value) -> Value {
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
                "params": params
            })
            .to_string(),
        ))
        .unwrap();
    let (status, _, body) = send_req(app, req).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "rpc {method} http status {status}: {}",
        String::from_utf8_lossy(&body)
    );
    serde_json::from_slice(&body).expect("valid json-rpc response")
}

async fn rpc_call_api_key(app: &Router, api_key: &str, method: &str, params: Value) -> Value {
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/rpc2")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {api_key}"))
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": method,
                "params": params
            })
            .to_string(),
        ))
        .unwrap();
    let (status, _, body) = send_req(app, req).await;
    assert_eq!(status, StatusCode::OK);
    serde_json::from_slice(&body).expect("valid json-rpc response")
}

async fn agent_post_v2_raw(app: &Router, token: &str, method: &str, params: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/clients/v2/rpc")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": "r1",
                "method": method,
                "params": params
            })
            .to_string(),
        ))
        .unwrap();
    let (status, _, body) = send_req(app, req).await;
    let val = serde_json::from_slice(&body).expect("valid v2 json response");
    (status, val)
}

async fn agent_post_v2(app: &Router, token: &str, method: &str, params: Value) -> Value {
    let (status, val) = agent_post_v2_raw(app, token, method, params).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "agent v2 {method} failed: {val}"
    );
    val
}

async fn add_client(app: &Router, cookie: &str, name: &str) -> (String, String) {
    let res = rpc_call(app, Some(cookie), "admin:addClient", json!({"name": name})).await;
    assert!(res["error"].is_null(), "addClient error: {res}");
    (
        res["result"]["uuid"].as_str().unwrap().to_string(),
        res["result"]["token"].as_str().unwrap().to_string(),
    )
}

// ============================================================================
// Test 1: Ping tasks CRUD, default_on enrollment, assignment guard & charts
// ============================================================================

#[tokio::test]
async fn s3_ping_tasks_crud_default_on_guard_and_dashboard_charts() {
    let env = TestEnvS3::new().await;
    let app = env.router();
    let cookie = env.login_admin(&app).await;
    // Let spawned login notification task finish while notifications are still disabled
    tokio::task::yield_now().await;

    let (u1, tok1) = add_client(&app, &cookie, "node-a").await;
    let (u2, tok2) = add_client(&app, &cookie, "node-b").await;

    // Create a default_on ping task explicitly assigned only to u1 (NOT u2)
    let added = rpc_call(
        &app,
        Some(&cookie),
        "admin:addPingTask",
        json!({
            "clients": [u1],
            "default_on": true,
            "name": "SH-CT",
            "target": "202.96.209.5",
            "type": "icmp",
            "interval": 60
        }),
    )
    .await;
    assert!(added["error"].is_null(), "addPingTask failed: {added}");
    let task_id = added["result"]["task_id"].as_u64().unwrap();
    assert!(task_id > 0);

    // Adding a NEW client u3 should auto-enroll it into default_on task, while u2 stays excluded!
    let (u3, _tok3) = add_client(&app, &cookie, "node-c").await;
    let list = rpc_call(&app, Some(&cookie), "admin:getAllPingTasks", json!({})).await;
    let tasks = list["result"].as_array().unwrap();
    assert_eq!(tasks.len(), 1);
    let assigned: Vec<String> = tasks[0]["clients"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(assigned.contains(&u1));
    assert!(!assigned.contains(&u2), "pre-existing client must NOT be silently matched by default_on");
    assert!(assigned.contains(&u3), "new client must be auto-enrolled into default_on task");

    // REST bridge GET /api/task/ping returns public ping tasks (no target field exposed)
    let (st, _, body) = send_req(
        &app,
        Request::builder().method(Method::GET).uri("/api/task/ping").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pub_tasks: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(pub_tasks["data"][0]["name"], json!("SH-CT"));
    assert!(pub_tasks["data"][0].get("target").is_none());

    // Assignment guard on agent.pingResult: u1 accepted, unassigned u2 rejected
    // Space samples 70s apart so they occupy 4 distinct 1m rollup buckets when queried over 1h
    let now = Utc::now();
    for (i, lat) in [20.0, 25.0, -1.0, 30.0].iter().enumerate() {
        let ts = now - ChronoDuration::seconds((280 - i * 70) as i64);
        let r1 = agent_post_v2(
            &app,
            &tok1,
            v2::METHOD_AGENT_PING_RESULT,
            json!({
                "task_id": task_id,
                "value": lat,
                "finished_at": ts.to_rfc3339()
            }),
        )
        .await;
        assert!(r1["error"].is_null());
    }
    // u2 is NOT assigned -> write is rejected by assignment guard (Go 1:1 error)
    let (u2_status, u2_resp) = agent_post_v2_raw(
        &app,
        &tok2,
        v2::METHOD_AGENT_PING_RESULT,
        json!({
            "task_id": task_id,
            "value": 99.0,
            "finished_at": now.to_rfc3339()
        }),
    )
    .await;
    assert_eq!(u2_status, StatusCode::BAD_REQUEST);
    assert!(!u2_resp["error"].is_null());

    let rec_u1 = rpc_call(
        &app,
        Some(&cookie),
        "public:getPingRecords",
        json!({"uuid": u1, "hours": "1"}),
    )
    .await;
    assert_eq!(rec_u1["result"]["count"], json!(4));

    let rec_u2 = rpc_call(
        &app,
        Some(&cookie),
        "public:getPingRecords",
        json!({"uuid": u2, "hours": "1"}),
    )
    .await;
    assert_eq!(rec_u2["result"]["count"], json!(0));

    // Mark u1 online via agent.report (dashboard packet_loss ranking only includes present/online nodes)
    let rep = agent_post_v2(
        &app,
        &tok1,
        v2::METHOD_AGENT_REPORT,
        json!({
            "report": {
                "cpu": {"usage": 10.0},
                "ram": {"total": 1000, "used": 200},
                "swap": {"total": 0, "used": 0},
                "load": {"load1": 0.1, "load5": 0.1, "load15": 0.1},
                "disk": {"total": 1000, "used": 100},
                "network": {"up": 0, "down": 0, "totalUp": 0, "totalDown": 0},
                "connections": {"tcp": 1, "udp": 0},
                "uptime": 100,
                "process": 10
            }
        }),
    )
    .await;
    assert!(rep["error"].is_null());

    // Dashboard charts reflect real latency, latency_jitter, and packet_loss for u1
    let charts = rpc_call(
        &app,
        Some(&cookie),
        "admin:getDashboardCharts",
        json!({"sections": "latency,latency_jitter,packet_loss"}),
    )
    .await;
    assert!(charts["error"].is_null(), "dashboard charts failed: {charts}");
    let latency_ranking = charts["result"]["latency"]["ranking"].as_array().unwrap();
    assert_eq!(latency_ranking.len(), 1);
    assert_eq!(latency_ranking[0]["uuid"], json!(u1));
    let loss_ranking = charts["result"]["packet_loss"]["ranking"].as_array().unwrap();
    assert_eq!(loss_ranking.len(), 1);
    assert_eq!(loss_ranking[0]["uuid"], json!(u1));
    assert!((loss_ranking[0]["loss_rate"].as_f64().unwrap() - 25.0).abs() < 0.1);

    // Order & Edit & Delete ping task
    let ord = rpc_call(
        &app,
        Some(&cookie),
        "admin:orderPingTask",
        json!({ task_id.to_string(): 42 }),
    )
    .await;
    assert!(ord["error"].is_null());

    let edit = rpc_call(
        &app,
        Some(&cookie),
        "admin:editPingTask",
        json!({
            "tasks": [{
                "id": task_id,
                "name": "SH-CT-V2",
                "clients": [u1],
                "default_on": false,
                "type": "icmp",
                "target": "202.96.209.5",
                "interval": 120,
                "weight": 42
            }]
        }),
    )
    .await;
    assert!(edit["error"].is_null(), "editPingTask error: {edit}");

    let del = rpc_call(
        &app,
        Some(&cookie),
        "admin:deletePingTask",
        json!({"id": [task_id]}),
    )
    .await;
    assert!(del["error"].is_null());

    // After deletion, public:getPingRecords returns 0 (no stale leakage)
    let after_del = rpc_call(
        &app,
        Some(&cookie),
        "public:getPingRecords",
        json!({"uuid": u1, "hours": "1"}),
    )
    .await;
    assert_eq!(after_del["result"]["count"], json!(0));
}

// ============================================================================
// Test 2: ReturnRoute rules, classifier, templates, state machine & public view
// ============================================================================

#[tokio::test]
async fn s3_return_route_classifier_templates_state_machine_and_dashboard() {
    let env = TestEnvS3::new().await;
    let app = env.router();
    let cookie = env.login_admin(&app).await;
    // Let spawned login notification task finish while notifications are still disabled
    tokio::task::yield_now().await;

    // 1. Rules & Classifier checks against embedded official rules
    let rules_resp = rpc_call(&app, Some(&cookie), "admin:getReturnRouteRules", json!({})).await;
    assert!(rules_resp["error"].is_null());
    assert!(rules_resp["result"]["rules"].is_object());

    let bad_update = rpc_call(
        &app,
        Some(&cookie),
        "admin:updateReturnRouteRules",
        json!({"rules": {"version": "broken"}}),
    )
    .await;
    assert!(!bad_update["error"].is_null());

    let mgr = ReturnRouteRuleManager::new(None, None);
    let rules = mgr.current();
    // Telecom CN2 GIA via >=2 59.43 CN2 backbone hops without 202.97 backbone
    let (cn2_gia, _) = classify_return_route_signatures_with_rules(
        &[
            ReturnRouteSignature { ip: "59.43.130.1".into(), asn: 4809, hidden: false },
            ReturnRouteSignature { ip: "59.43.130.2".into(), asn: 4809, hidden: false },
        ],
        &rules,
    );
    assert_eq!(cn2_gia, "CN2 GIA");

    // Mobile CMIN2 via AS58807
    let (cmin2, _) = classify_return_route_signatures_with_rules(
        &[ReturnRouteSignature { ip: "223.120.1.1".into(), asn: 58807, hidden: false }],
        &rules,
    );
    assert_eq!(cmin2, "CMIN2");

    // Unicom CUG VIP via AS10099 + AS9929
    let (cug_vip, _) = classify_return_route_signatures_with_rules(
        &[
            ReturnRouteSignature { ip: "210.78.1.1".into(), asn: 10099, hidden: false },
            ReturnRouteSignature { ip: "218.105.1.1".into(), asn: 9929, hidden: false },
        ],
        &rules,
    );
    assert_eq!(cug_vip, "CUG VIP");

    // 2. Templates + auto-apply to new client
    let tpl_add = rpc_call(
        &app,
        Some(&cookie),
        "admin:addReturnRouteTemplate",
        json!({
            "name": "SH-CT-CN2",
            "carrier": "telecom",
            "region": "上海",
            "target": "202.96.209.5",
            "ip_version": 4,
            "expected_line": "CN2 GIA",
            "protocol": "icmp",
            "interval": 180,
            "switch_confirm": 2,
            "recovery_confirm": 2,
            "cooldown": 60,
            "notify": true,
            "notify_recovery": true,
            "enabled": true,
            "apply_to_new": true
        }),
    )
    .await;
    assert!(tpl_add["error"].is_null(), "addReturnRouteTemplate: {tpl_add}");
    let tpl_id = tpl_add["result"]["template_id"].as_u64().unwrap();

    // New client gets template auto-applied!
    let (u1, tok1) = add_client(&app, &cookie, "hk-node").await;
    let q_tasks = rpc_call(
        &app,
        Some(&cookie),
        "admin:queryReturnRouteTasks",
        json!({"page": 1, "page_size": 20}),
    )
    .await;
    assert_eq!(q_tasks["result"]["total"], json!(1));
    let task_id = q_tasks["result"]["tasks"][0]["id"].as_u64().unwrap();

    // Re-applying same template skips duplicate slot
    let reapply = rpc_call(
        &app,
        Some(&cookie),
        "admin:applyReturnRouteTemplates",
        json!({"template_ids": [tpl_id], "clients": [u1]}),
    )
    .await;
    assert_eq!(reapply["result"]["created"], json!(0));
    assert_eq!(reapply["result"]["skipped"], json!(1));

    // Duplicate task creation rejected
    let dup = rpc_call(
        &app,
        Some(&cookie),
        "admin:addReturnRouteTask",
        json!({
            "name": "dup",
            "client": u1,
            "carrier": "telecom",
            "region": "上海",
            "target": "202.96.209.5",
            "ip_version": 4,
            "expected_line": "CN2 GIA"
        }),
    )
    .await;
    assert!(!dup["error"].is_null());

    // 3. State machine: healthy -> observing -> switched -> recovery via agent.routeResult
    let send_route = |hops: Value| {
        let app = app.clone();
        let tok1 = tok1.clone();
        async move {
            agent_post_v2(
                &app,
                &tok1,
                v2::METHOD_AGENT_ROUTE_RESULT,
                json!({
                    "task_id": task_id,
                    "target": "202.96.209.5",
                    "protocol": "icmp",
                    "hops": hops,
                    "finished_at": Utc::now().to_rfc3339()
                }),
            )
            .await
        }
    };

    // Probe 1: CN2 GIA (>=2 59.43 hops, no 202.97 backbone) -> healthy
    let r = send_route(json!([
        {"ttl": 1, "ip": "10.0.0.1", "latency_ms": 1.0},
        {"ttl": 2, "ip": "59.43.130.1", "latency_ms": 30.0},
        {"ttl": 3, "ip": "59.43.130.2", "latency_ms": 35.0},
        {"ttl": 4, "ip": "202.96.209.5", "latency_ms": 40.0}
    ]))
    .await;
    assert!(r["error"].is_null());
    let summary = rpc_call(&app, Some(&cookie), "admin:getReturnRouteSummary", json!({})).await;
    assert_eq!(summary["result"]["healthy"], json!(1));

    // Probe 2: 163 (202.97.50.1) -> stays healthy while building candidate_count=1 (switch_confirm=2)
    let _ = send_route(json!([
        {"ttl": 1, "ip": "10.0.0.1", "latency_ms": 1.0},
        {"ttl": 2, "ip": "202.97.50.1", "latency_ms": 50.0},
        {"ttl": 3, "ip": "202.96.209.5", "latency_ms": 60.0}
    ]))
    .await;
    let page = rpc_call(
        &app,
        Some(&cookie),
        "admin:queryReturnRouteTasks",
        json!({"task_id": task_id}),
    )
    .await;
    assert_eq!(page["result"]["statuses"][0]["state"], json!("healthy"));
    assert_eq!(page["result"]["statuses"][0]["candidate_line"], json!("163"));
    assert_eq!(page["result"]["statuses"][0]["candidate_count"], json!(1));

    // Probe 3: 163 again -> switched + switch event!
    let _ = send_route(json!([
        {"ttl": 1, "ip": "10.0.0.1", "latency_ms": 1.0},
        {"ttl": 2, "ip": "202.97.50.1", "latency_ms": 50.0},
        {"ttl": 3, "ip": "202.96.209.5", "latency_ms": 60.0}
    ]))
    .await;
    let summary = rpc_call(&app, Some(&cookie), "admin:getReturnRouteSummary", json!({})).await;
    assert_eq!(summary["result"]["switched"], json!(1));

    // Dashboard shows return_route switched & alert item
    let dash = rpc_call(&app, Some(&cookie), "admin:getDashboard", json!({})).await;
    assert_eq!(dash["result"]["return_route"]["switched"], json!(1));
    assert_eq!(dash["result"]["alerts"]["return_route"]["current"], json!(1));
    assert_eq!(dash["result"]["alerts"]["return_route"]["affected_nodes"], json!(1));

    let items = rpc_call(
        &app,
        Some(&cookie),
        "admin:getDashboardAlertItems",
        json!({"kind": "return_route"}),
    )
    .await;
    assert_eq!(items["result"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(items["result"]["items"][0]["node_uuid"], json!(u1));

    // Public return routes exposes current line (and respects hidden clients)
    let pub_rr = rpc_call(&app, None, "public:getPublicReturnRoutes", json!({})).await;
    assert_eq!(pub_rr["result"].as_array().unwrap().len(), 1);
    assert_eq!(pub_rr["result"][0]["client"], json!(u1));

    // Probe 4 & 5: CN2 GIA twice -> recovery!
    let cn2_hops = json!([
        {"ttl": 1, "ip": "10.0.0.1", "latency_ms": 1.0},
        {"ttl": 2, "ip": "59.43.130.1", "latency_ms": 30.0},
        {"ttl": 3, "ip": "59.43.130.2", "latency_ms": 35.0},
        {"ttl": 4, "ip": "202.96.209.5", "latency_ms": 40.0}
    ]);
    let _ = send_route(cn2_hops.clone()).await;
    let _ = send_route(cn2_hops).await;
    let summary = rpc_call(&app, Some(&cookie), "admin:getReturnRouteSummary", json!({})).await;
    assert_eq!(summary["result"]["healthy"], json!(1));
    assert_eq!(summary["result"]["switched"], json!(0));

    let events = rpc_call(
        &app,
        Some(&cookie),
        "admin:queryReturnRouteEvents",
        json!({"page": 1, "page_size": 10}),
    )
    .await;
    let ev_kinds: Vec<&str> = events["result"]["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert!(ev_kinds.contains(&"switch"));
    assert!(ev_kinds.contains(&"recovery"));
}

// ============================================================================
// Test 3: Notifications, Defaults, Silences, Alert Center & 6-Kind Dashboard Alerts
// ============================================================================

#[tokio::test]
async fn s3_notifications_defaults_silences_alert_center_and_dashboard_alerts() {
    let env = TestEnvS3::new().await;
    let app = env.router();
    let cookie = env.login_admin(&app).await;
    // Let spawned login notification task finish while notifications are still disabled
    tokio::task::yield_now().await;

    // 1. Configure all 4 new-client defaults BEFORE adding a client
    let d_off = rpc_call(
        &app,
        Some(&cookie),
        "admin:setOfflineNotificationDefault",
        json!({"enabled": true, "grace_period": 120}),
    )
    .await;
    assert!(d_off["error"].is_null());

    let d_loss = rpc_call(
        &app,
        Some(&cookie),
        "admin:setPingLossNotificationDefault",
        json!({
            "enabled": true,
            "window_seconds": 60,
            "loss_threshold": 10.0,
            "minimum_samples": 2,
            "cooldown_seconds": 300
        }),
    )
    .await;
    assert!(d_loss["error"].is_null());

    let d_lat = rpc_call(
        &app,
        Some(&cookie),
        "admin:setLatencyAnomalyNotificationDefault",
        json!({
            "enabled": true,
            "window_seconds": 300,
            "minimum_samples": 10,
            "cooldown_seconds": 600,
            "lower_deviation_percent": 25.0,
            "upper_deviation_percent": 30.0,
            "baseline_window_seconds": 86400,
            "baseline_minimum_samples": 20
        }),
    )
    .await;
    assert!(d_lat["error"].is_null());

    let d_tr = rpc_call(
        &app,
        Some(&cookie),
        "admin:setTrafficReportDefault",
        json!({
            "enabled": true,
            "daily": true,
            "weekly": false,
            "monthly": false,
            "include_traffic": true,
            "include_billing": true
        }),
    )
    .await;
    assert!(d_tr["error"].is_null());

    // Create a default_on ping task and a default_on load rule
    let pt = rpc_call(
        &app,
        Some(&cookie),
        "admin:addPingTask",
        json!({
            "clients": [],
            "default_on": true,
            "name": "BJ-CM",
            "target": "221.179.155.161",
            "type": "icmp",
            "interval": 60
        }),
    )
    .await;
    let ping_id = pt["result"]["task_id"].as_u64().unwrap();

    let ln = rpc_call(
        &app,
        Some(&cookie),
        "admin:addLoadNotification",
        json!({
            "clients": [],
            "default_on": true,
            "name": "High CPU",
            "metric": "cpu",
            "threshold": 80.0,
            "ratio": 0.5,
            "interval": 5
        }),
    )
    .await;
    assert!(ln["error"].is_null(), "addLoadNotification: {ln}");
    let load_id = ln["result"]["task_id"].as_u64().unwrap();

    // Add client -> should automatically get offline, traffic report, ping loss/latency, and load rule!
    let (u1, tok1) = add_client(&app, &cookie, "alert-node").await;

    let off_list = rpc_call(&app, Some(&cookie), "admin:listOfflineNotifications", json!({})).await;
    assert_eq!(off_list["result"].as_array().unwrap().len(), 1);
    assert_eq!(off_list["result"][0]["grace_period"], json!(120));

    let tr_list = rpc_call(
        &app,
        Some(&cookie),
        "admin:listTrafficReportNotifications",
        json!({}),
    )
    .await;
    assert_eq!(tr_list["result"].as_array().unwrap().len(), 1);
    assert_eq!(tr_list["result"][0]["daily"], json!(true));

    let pl_list = rpc_call(
        &app,
        Some(&cookie),
        "admin:listPingLossNotifications",
        json!({}),
    )
    .await;
    assert_eq!(pl_list["result"].as_array().unwrap().len(), 1);
    assert_eq!(pl_list["result"][0]["task_id"], json!(ping_id));
    assert_eq!(pl_list["result"][0]["loss_enabled"], json!(true));
    assert_eq!(pl_list["result"][0]["latency_enabled"], json!(true));

    // Set expiring soon + traffic limit so billing & traffic dashboard alerts trigger too
    let exp_soon = (Utc::now() + ChronoDuration::days(3)).to_rfc3339();
    let ed = rpc_call(
        &app,
        Some(&cookie),
        "admin:editClient",
        json!({
            "uuid": u1,
            "price": 10.0,
            "currency": "USD",
            "billing_cycle": 30,
            "expired_at": exp_soon,
            "traffic_limit": 1000,
            "traffic_limit_type": "sum"
        }),
    )
    .await;
    assert!(ed["error"].is_null(), "editClient: {ed}");

    // Client is offline -> dashboard offline alert & billing alert trigger
    let dash_off = rpc_call(&app, Some(&cookie), "admin:getDashboard", json!({})).await;
    assert_eq!(dash_off["result"]["alerts"]["offline"]["current"], json!(1));
    assert_eq!(dash_off["result"]["alerts"]["billing"]["current"], json!(1));

    // Report high CPU (95%) and high traffic (900/1000 = 90%) -> online, resource & traffic alerts!
    let _ = agent_post_v2(
        &app,
        &tok1,
        v2::METHOD_AGENT_REPORT,
        json!({
            "report": {
                "cpu": {"usage": 95.0},
                "ram": {"used": 100, "total": 1000},
                "swap": {"used": 0, "total": 0},
                "disk": {"used": 100, "total": 1000},
                "load": {"load1": 2.0},
                "network": {"up": 0, "down": 0, "totalUp": 500, "totalDown": 400},
                "connections": {"tcp": 5, "udp": 1},
                "process": 50
            }
        }),
    )
    .await;

    let dash_on = rpc_call(&app, Some(&cookie), "admin:getDashboard", json!({})).await;
    assert_eq!(dash_on["result"]["alerts"]["offline"]["current"], json!(0));
    assert_eq!(dash_on["result"]["alerts"]["resource"]["current"], json!(1));
    assert_eq!(dash_on["result"]["alerts"]["traffic"]["current"], json!(1));
    assert_eq!(dash_on["result"]["alerts"]["billing"]["current"], json!(1));

    // Write 100% loss ping samples & run ping_loss evaluator -> triggers latency_loss alert!
    let now = Utc::now();
    for i in 0..3 {
        env.state
            .ping_tasks
            .save_ping_record(PingRecord {
                client: u1.clone(),
                task_id: ping_id,
                value: -1.0,
                time: now - ChronoDuration::seconds(10 + i * 5),
            })
            .await
            .unwrap();
    }
    env.state.notifier.check_ping_loss_notifications().await;

    let lat_items = rpc_call(
        &app,
        Some(&cookie),
        "admin:getDashboardAlertItems",
        json!({"kind": "latency_loss"}),
    )
    .await;
    assert_eq!(lat_items["result"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(lat_items["result"]["items"][0]["title"], json!("丢包异常"));

    // Alert center & generic silence
    let ac = rpc_call(&app, Some(&cookie), "admin:listAlertCenter", json!({})).await;
    let ac_items = ac["result"].as_array().unwrap();
    assert!(!ac_items.is_empty(), "expected active ping loss alert in alert center");

    let target = ac_items[0]["target"].as_str().unwrap().to_string();
    let kind = ac_items[0]["kind"].as_str().unwrap().to_string();
    let sil = rpc_call(
        &app,
        Some(&cookie),
        "admin:setAlertCenterSilence",
        json!({"kind": kind, "target": target, "mode": "24h"}),
    )
    .await;
    assert!(sil["error"].is_null(), "setAlertCenterSilence: {sil}");

    let ac2 = rpc_call(&app, Some(&cookie), "admin:listAlertCenter", json!({})).await;
    assert_eq!(ac2["result"][0]["silenced"], json!(true));

    // Load notification cleanup + invalid dashboard alert kind check
    let bad_kind = rpc_call(
        &app,
        Some(&cookie),
        "admin:getDashboardAlertItems",
        json!({"kind": "nonexistent"}),
    )
    .await;
    assert!(!bad_kind["error"].is_null());

    // Delete load rule cleanly
    let del_ln = rpc_call(
        &app,
        Some(&cookie),
        "admin:deleteLoadNotification",
        json!({"id": [load_id]}),
    )
    .await;
    assert!(del_ln["error"].is_null());

    // Manual daily traffic report send (with notification disabled, succeeds with sent=false/count)
    let send_rep = rpc_call(
        &app,
        Some(&cookie),
        "admin:sendDailyTrafficReport",
        json!({}),
    )
    .await;
    assert!(send_rep["error"].is_null(), "sendDailyTrafficReport: {send_rep}");
}

// ============================================================================
// Test 4: Billing Center (currency, FX, price versions, accrual, entries, void) & Auto-Renewal
// ============================================================================

#[tokio::test]
async fn s3_billing_center_fx_entries_void_and_auto_renewal() {
    // Pure math checks: currency normalization + exact big-rat conversion + half-away-from-zero
    assert_eq!(normalize_currency("$"), ("USD".into(), true));
    assert_eq!(normalize_currency("￥"), ("CNY".into(), true));
    assert_eq!(normalize_currency("RMB"), ("CNY".into(), true));
    assert_eq!(normalize_currency("CA$"), ("CAD".into(), true));
    assert_eq!(normalize_currency("HK$"), ("HKD".into(), true));
    assert_eq!(normalize_currency("ZZZ"), ("ZZZ".into(), false));

    assert_eq!(parse_amount_micros("12.345678").unwrap(), 12_345_678);
    assert_eq!(format_amount_micros(-12_345_678), "-12.345678");
    // Half-away-from-zero rounding
    assert_eq!(multiply_ratio(1, 1, 2).unwrap(), 1);
    assert_eq!(multiply_ratio(-1, 1, 2).unwrap(), -1);
    let mut rates = HashMap::new();
    rates.insert("USD".into(), "1".into());
    rates.insert("CNY".into(), "7.25".into());
    rates.insert("EUR".into(), "0.9".into());
    assert_eq!(convert_micros(10_000_000, "USD", "CNY", &rates).unwrap(), 72_500_000);

    let env = TestEnvS3::new().await;
    let app = env.router();
    let cookie = env.login_admin(&app).await;
    // Let spawned login notification task finish while notifications are still disabled
    tokio::task::yield_now().await;

    // Spin up local mock Frankfurter FX server
    let fx_router = Router::new().route(
        "/latest",
        get(|| async {
            axum::Json(json!({
                "base": "USD",
                "rates": {
                    "CNY": 7.2,
                    "EUR": 0.92,
                    "GBP": 0.79,
                    "CAD": 1.36,
                    "HKD": 7.82
                }
            }))
        }),
    );
    let fx_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fx_addr = fx_listener.local_addr().unwrap();
    let fx_handle = tokio::spawn(async move {
        let _ = axum::serve(fx_listener, fx_router).await;
    });

    // Add client & configure $10/month recurring price (captures BillingPriceVersion)
    let (u1, tok1) = add_client(&app, &cookie, "vps-us").await;
    let future_exp = (Utc::now() + ChronoDuration::days(15)).to_rfc3339();
    let ed = rpc_call(
        &app,
        Some(&cookie),
        "admin:editClient",
        json!({
            "uuid": u1,
            "price": 10.0,
            "currency": "$",
            "billing_cycle": 30,
            "expired_at": future_exp,
            "auto_renewal": true
        }),
    )
    .await;
    assert!(ed["error"].is_null(), "editClient: {ed}");

    // Refresh FX from mock server -> backfills price version FX snapshot!
    let snap = env
        .state
        .billing
        .refresh_fx(&format!("http://{fx_addr}/latest"))
        .await
        .expect("refresh_fx");
    assert_eq!(snap.provider, "frankfurter");

    // Overview, Servers, Monthly, Yearly
    let ov = rpc_call(
        &app,
        Some(&cookie),
        "admin:getBillingOverview",
        json!({"currency": "CNY"}),
    )
    .await;
    assert!(ov["error"].is_null(), "getBillingOverview: {ov}");
    assert_eq!(ov["result"]["currency"], json!("CNY"));
    assert_eq!(ov["result"]["fx"]["status"], json!("latest"));
    assert_eq!(ov["result"]["summary"]["month"]["base"], json!("72.000000"));
    assert_eq!(ov["result"]["summary"]["expiring_within_30_days"], json!(1));

    let srv = rpc_call(
        &app,
        Some(&cookie),
        "admin:getBillingServers",
        json!({"currency": "USD"}),
    )
    .await;
    assert_eq!(srv["result"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(srv["result"]["items"][0]["billing_status"], json!("recurring"));
    assert_eq!(srv["result"]["items"][0]["monthly_average"], json!("10.000000"));

    let mon = rpc_call(
        &app,
        Some(&cookie),
        "admin:getBillingMonthly",
        json!({"currency": "USD"}),
    )
    .await;
    assert!(mon["error"].is_null());
    assert_eq!(mon["result"]["items"][0]["base"], json!("10.000000"));

    let yr = rpc_call(
        &app,
        Some(&cookie),
        "admin:getBillingYearly",
        json!({"currency": "USD"}),
    )
    .await;
    assert!(yr["error"].is_null());

    // Addon entries + Idempotency + Void reversal
    let tr1 = rpc_call(
        &app,
        Some(&cookie),
        "admin:createBillingTrafficReset",
        json!({
            "uuid": u1,
            "amount": "2.50",
            "currency": "USD",
            "note": "extra 1TB",
            "idempotency_key": "reset-001"
        }),
    )
    .await;
    assert!(tr1["error"].is_null(), "createBillingTrafficReset: {tr1}");
    let tr_id = tr1["result"]["id"].as_u64().unwrap();
    // Duplicate idempotency_key returns same entry ID
    let tr2 = rpc_call(
        &app,
        Some(&cookie),
        "admin:createBillingTrafficReset",
        json!({
            "uuid": u1,
            "amount": "2.50",
            "currency": "USD",
            "idempotency_key": "reset-001"
        }),
    )
    .await;
    assert_eq!(tr2["result"]["id"], json!(tr_id));

    let ip_chg = rpc_call(
        &app,
        Some(&cookie),
        "admin:createBillingIPChange",
        json!({"uuid": u1, "amount": "5", "currency": "USD", "idempotency_key": "ip-001"}),
    )
    .await;
    assert!(ip_chg["error"].is_null());

    let one_fee = rpc_call(
        &app,
        Some(&cookie),
        "admin:createBillingOneTimeFee",
        json!({"uuid": u1, "amount": "3", "currency": "USD", "idempotency_key": "fee-001"}),
    )
    .await;
    assert!(one_fee["error"].is_null());
    assert_eq!(one_fee["result"]["type"], json!("adjustment"));

    // Void the traffic reset entry via REST bridge
    let (st, _, body) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/api/admin/billing/entries/{tr_id}/void"))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, format!("session_token={cookie}"))
            .body(Body::from(json!({"reason": "duplicate order"}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "void via REST failed: {}", String::from_utf8_lossy(&body));
    let void_json: Value = serde_json::from_slice(&body).unwrap();
    let rev_id = void_json["data"]["id"].as_u64().unwrap();
    assert_eq!(void_json["data"]["type"], json!("reversal"));
    assert_eq!(void_json["data"]["original_amount_micros"], json!(-2_500_000));

    // Voiding a reversal entry must be rejected
    let void_rev = rpc_call(
        &app,
        Some(&cookie),
        "admin:voidBillingEntry",
        json!({"id": rev_id.to_string(), "reason": "nope"}),
    )
    .await;
    assert!(!void_rev["error"].is_null());

    // Entries query shows all rows & voided flag
    let entries = rpc_call(
        &app,
        Some(&cookie),
        "admin:getBillingEntries",
        json!({"currency": "USD", "client": u1}),
    )
    .await;
    assert!(entries["error"].is_null());
    let items = entries["result"]["items"].as_array().unwrap();
    assert!(items.iter().any(|r| r["id"] == json!(tr_id) && r["voided"] == json!(true)));

    // Auto-renewal: make client due & present (online), verify expiry advances & renewal version captured
    let past_exp = Utc::now() - ChronoDuration::hours(2);
    let _ = rpc_call(
        &app,
        Some(&cookie),
        "admin:editClient",
        json!({"uuid": u1, "expired_at": format_db_time(past_exp)}),
    )
    .await;
    // Mark client present via POST report
    let _ = agent_post_v2(
        &app,
        &tok1,
        v2::METHOD_AGENT_REPORT,
        json!({"report": {"cpu": {"usage": 10.0}}}),
    )
    .await;
    let due_client = env.state.clients.get_client_by_uuid(&u1).unwrap().unwrap();
    renewal::check_and_auto_renewal(
        &env.state.db,
        &env.state.clients,
        &env.state.agent_hub,
        &env.state.message_sender,
        &due_client,
    );
    let renewed = env.state.clients.get_client_by_uuid(&u1).unwrap().unwrap();
    assert!(
        renewed.expired_at.unwrap() > Utc::now(),
        "expected auto-renewal to advance expired_at past now"
    );

    // Ensure accrual helper executes cleanly
    let yday = billing::yesterday_in_beijing(Utc::now());
    env.state.billing.ensure_accrued_through(yday).unwrap();

    fx_handle.abort();
}

// ============================================================================
// Test 5: Message Senders, Routes, Digest Batching, API Key Guard & Go Helper IPC
// ============================================================================

#[tokio::test]
async fn s3_message_senders_routes_digest_api_key_guard_and_helper() {
    let env = TestEnvS3::new().await;
    let app = env.router();
    let cookie = env.login_admin(&app).await;
    // Let spawned login notification task finish while notifications are still disabled
    tokio::task::yield_now().await;

    // 1. Set API key and verify deny_api_key blocks provider RPCs
    let set_key = rpc_call(
        &app,
        Some(&cookie),
        "admin:editSettings",
        json!({"api_key": "test-api-key-123456"}),
    )
    .await;
    assert!(set_key["error"].is_null());

    let api_get = rpc_call_api_key(
        &app,
        "test-api-key-123456",
        "admin:getMessageSenderProvider",
        json!({}),
    )
    .await;
    assert_eq!(api_get["error"]["code"], json!(-32041));

    let api_set = rpc_call_api_key(
        &app,
        "test-api-key-123456",
        "admin:setMessageSenderProvider",
        json!({"name": "webhook", "addition": "{}"}),
    )
    .await;
    assert_eq!(api_set["error"]["code"], json!(-32041));

    // Human admin gets all 8 built-in provider config templates
    let templates = rpc_call(
        &app,
        Some(&cookie),
        "admin:getMessageSenderProvider",
        json!({}),
    )
    .await;
    assert!(templates["error"].is_null());
    let obj = templates["result"].as_object().unwrap();
    for name in [
        "empty",
        "email",
        "telegram",
        "bark",
        "Server酱³",
        "Server酱Turbo",
        "webhook",
        "Javascript",
    ] {
        assert!(obj.contains_key(name), "missing message sender template {name}");
    }

    // 2. Spin up mock webhook receiver & test webhook delivery + digest batching
    let received: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let rec_clone = Arc::clone(&received);
    let hook_router = Router::new().route(
        "/hook",
        any(move |body: String| {
            let rec = Arc::clone(&rec_clone);
            async move {
                rec.lock().unwrap().push(body);
                StatusCode::OK
            }
        }),
    );
    let hook_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook_addr = hook_listener.local_addr().unwrap();
    let hook_handle = tokio::spawn(async move {
        let _ = axum::serve(hook_listener, hook_router).await;
    });

    // Configure webhook provider & route all notification kinds to webhook + enable notifications
    let set_wh = rpc_call(
        &app,
        Some(&cookie),
        "admin:setMessageSenderProvider",
        json!({
            "name": "webhook",
            "addition": json!({
                "url": format!("http://{hook_addr}/hook"),
                "method": "POST",
                "content_type": "application/json",
                "body": "{\"event\":\"{{event}}\",\"msg\":\"{{message}}\"}"
            }).to_string()
        }),
    )
    .await;
    assert!(set_wh["error"].is_null(), "set webhook: {set_wh}");

    let mut routes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for kind in [
        "offline",
        "online",
        "load",
        "ping_loss",
        "ping_latency",
        "return_route",
        "mainland_reachability",
        "traffic",
        "expire",
        "renew",
        "login",
        "traffic_report_daily",
    ] {
        routes.insert(kind.to_string(), vec!["webhook".to_string()]);
    }
    let ed_set = rpc_call(
        &app,
        Some(&cookie),
        "admin:editSettings",
        json!({
            "notification_enabled": true,
            "notification_routes": routes,
            "notification_digest_enabled": true,
            "notification_digest_seconds": 60,
            "traffic_report_time": "08:30"
        }),
    )
    .await;
    assert!(ed_set["error"].is_null(), "editSettings: {ed_set}");

    // Ensure settings roundtrip
    let got_set = rpc_call(&app, Some(&cookie), "admin:getSettings", json!({})).await;
    assert_eq!(got_set["result"]["traffic_report_time"], json!("08:30"));
    assert_eq!(got_set["result"]["notification_digest_seconds"], json!(60));

    // Send test message directly to webhook
    let test_send = rpc_call(
        &app,
        Some(&cookie),
        "admin:testSendMessage",
        json!({"provider": "webhook"}),
    )
    .await;
    assert!(test_send["error"].is_null(), "testSendMessage failed: {test_send}");
    {
        let msgs = received.lock().unwrap();
        assert_eq!(msgs.len(), 1, "unexpected webhook msgs: {msgs:?}");
        assert!(msgs[0].contains("This is a test message from Lite."));
    }

    // Digest batching: send 2 offline events for 2 clients -> queued until flush_digest_batches() merges into 1 webhook POST!
    let (dc1_uuid, _) = add_client(&app, &cookie, "digest-node-1").await;
    let (dc2_uuid, _) = add_client(&app, &cookie, "digest-node-2").await;
    let dc1 = env.state.clients.get_client_by_uuid(&dc1_uuid).unwrap().unwrap();
    let dc2 = env.state.clients.get_client_by_uuid(&dc2_uuid).unwrap().unwrap();
    received.lock().unwrap().clear();
    env.state.message_sender.sync_providers().await.unwrap();
    env.state
        .message_sender
        .send_event(EventMessage {
            kind: KIND_OFFLINE.to_string(),
            event: EVENT_OFFLINE.to_string(),
            clients: vec![dc1],
            time: Utc::now(),
            message: "node went offline".to_string(),
            emoji: "🔴".to_string(),
        })
        .await
        .unwrap();
    env.state
        .message_sender
        .send_event(EventMessage {
            kind: KIND_OFFLINE.to_string(),
            event: EVENT_OFFLINE.to_string(),
            clients: vec![dc2],
            time: Utc::now(),
            message: "node went offline".to_string(),
            emoji: "🔴".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(received.lock().unwrap().len(), 0, "events should be buffered in digest window");
    env.state.message_sender.flush_digest_batches().await;
    // Allow flush delivery to complete
    tokio::time::sleep(Duration::from_millis(50)).await;
    {
        let msgs = received.lock().unwrap();
        assert_eq!(msgs.len(), 1, "digest batch should merge into 1 delivery: {msgs:?}");
        assert!(msgs[0].contains("digest-node-1"), "missing digest-node-1: {}", msgs[0]);
        assert!(msgs[0].contains("digest-node-2"), "missing digest-node-2: {}", msgs[0]);
    }

    // 3. Optional live Go `lite-plus-helper` Javascript sender test (runs when LITE_HELPER_BIN is present)
    if let Ok(bin) = std::env::var("LITE_HELPER_BIN") {
        if !bin.trim().is_empty() && std::path::Path::new(&bin).exists() {
            received.lock().unwrap().clear();
            let js_script = format!(
                r#"async function sendMessage(message, title) {{
                    return true;
                }}
                async function sendEvent(event) {{
                    const r = await fetch("http://{hook_addr}/hook", {{
                        method: "POST",
                        headers: {{ "Content-Type": "text/plain" }},
                        body: "JS:" + event.event + ":" + event.message
                    }});
                    return r.ok;
                }}"#
            );
            let set_js = rpc_call(
                &app,
                Some(&cookie),
                "admin:setMessageSenderProvider",
                json!({
                    "name": "Javascript",
                    "addition": json!({ "script": js_script }).to_string()
                }),
            )
            .await;
            assert!(set_js["error"].is_null(), "set Javascript provider: {set_js}");
            let test_js = rpc_call(
                &app,
                Some(&cookie),
                "admin:testSendMessage",
                json!({"provider": "Javascript"}),
            )
            .await;
            assert!(test_js["error"].is_null(), "testSendMessage Javascript: {test_js}");
            let msgs = received.lock().unwrap();
            assert_eq!(msgs.len(), 1);
            assert!(msgs[0].starts_with("JS:Test:"));
        }
    }

    env.state.helper.shutdown().await;
    hook_handle.abort();
}

// ============================================================================
// Test 6: S3 Audit P1/P2 Regressions
//   P1-1 Traffic report error propagation (no fake 0 B)
//   P1-2 Login notification GeoIP fallback + Go format + 🔑 emoji
//   P1-3 Traffic report retention backfill + legacy 8/35d restore
//   P1-5 + P2-2 BGP env URL auto-refresh on watcher start + FX streaming 1MB cap
//   P1-7 Shared deny_api_key rejects non-user / empty-session principals
//   P2-7 listPingLossNotifications ORDER BY id DESC + full sanitized client_info
// ============================================================================

#[tokio::test]
async fn s3_audit_p1_p2_regressions() {
    let env = TestEnvS3::new().await;
    let app = env.router();
    let cookie = env.login_admin(&app).await;
    tokio::task::yield_now().await;

    // Spin up local mock server for webhook, BGP rules, and oversized FX body
    let received: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let rec_c = Arc::clone(&received);
    let mut bgp_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for &g in lite_plus_server::database::return_route::rules::REQUIRED_ASN_GROUPS {
        bgp_groups.insert(g.to_string(), Vec::new());
    }
    bgp_groups.get_mut("cmin2").unwrap().push("198.51.100.0/24".to_string());
    let bgp_payload = json!({
        "schema_version": 1,
        "generated_at": Utc::now().to_rfc3339(),
        "source": "audit-mock-bgp",
        "prefix_groups": bgp_groups
    })
    .to_string();
    let bgp_c = bgp_payload.clone();
    let mock_router = Router::new()
        .route(
            "/hook",
            any(move |body: String| {
                let rec = Arc::clone(&rec_c);
                async move {
                    rec.lock().unwrap().push(body);
                    StatusCode::OK
                }
            }),
        )
        .route(
            "/bgp.json",
            get(move || {
                let p = bgp_c.clone();
                async move { (StatusCode::OK, p) }
            }),
        )
        .route(
            "/big-fx",
            get(|| async move { (StatusCode::OK, "x".repeat(1_200_000)) }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mock_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_router).await;
    });

    // Enable webhook notifications for login + daily report; disable GeoIP so fallback="unknown"
    let _ = rpc_call(
        &app,
        Some(&cookie),
        "admin:setMessageSenderProvider",
        json!({
            "name": "webhook",
            "addition": json!({
                "url": format!("http://{addr}/hook"),
                "method": "POST",
                "content_type": "application/json",
                "body": "{{message}}"
            })
            .to_string()
        }),
    )
    .await;
    let mut routes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for kind in lite_plus_server::utils::message_sender::ALL_KINDS {
        routes.insert((*kind).to_string(), vec!["webhook".to_string()]);
    }
    let _ = rpc_call(
        &app,
        Some(&cookie),
        "admin:editSettings",
        json!({
            "notification_enabled": true,
            "login_notification": true,
            "geo_ip_enabled": false,
            "notification_routes": routes
        }),
    )
    .await;
    env.state.message_sender.sync_providers().await.unwrap();

    // P1-2: Login notification format "{method}: {ip} ({loc})\n{ua}" with "🔑" emoji
    received.lock().unwrap().clear();
    env.state
        .notifier
        .send_login_notification("admin", "password", "198.51.100.1", "AuditAgent/1.0")
        .await;
    {
        let msgs = received.lock().unwrap();
        assert_eq!(msgs.len(), 1, "expected 1 login notification: {msgs:?}");
        assert!(msgs[0].contains("🔑🔑🔑"), "expected 🔑 emoji: {}", msgs[0]);
        assert!(
            msgs[0].contains("password: 198.51.100.1 (unknown)"),
            "expected Go login format: {}",
            msgs[0]
        );
        assert!(msgs[0].contains("AuditAgent/1.0"), "missing UA: {}", msgs[0]);
    }

    // P1-7: Shared deny_api_key rejects MCP delegation & empty session_token principals
    {
        let mcp_meta = lite_plus_server::rpc::ContextMeta {
            principal: lite_plus_server::rpc::Principal {
                kind: lite_plus_server::rpc::PrincipalType::McpDelegation,
                user_uuid: "u-admin".into(),
                client_uuid: String::new(),
                lease_id: "lease-1".into(),
                is_api_key: false,
                roles: vec![lite_plus_server::rpc::ROLE_ADMIN.into()],
            },
            user_uuid: "u-admin".into(),
            session_token: "some-tok".into(),
            remote_ip: "127.0.0.1".into(),
            ..Default::default()
        };
        let err = lite_plus_server::web::jsonrpc::deny_api_key(&mcp_meta)
            .expect_err("MCP delegation must be denied");
        assert_eq!(err.code, lite_plus_server::rpc::PERMISSION_DENIED);
        assert_eq!(err.message, "This action requires an administrator session");

        let empty_sess_meta = lite_plus_server::rpc::ContextMeta {
            principal: lite_plus_server::rpc::Principal::user("u-admin"),
            user_uuid: "u-admin".into(),
            session_token: String::new(),
            remote_ip: "127.0.0.1".into(),
            ..Default::default()
        };
        let err2 = lite_plus_server::web::jsonrpc::deny_api_key(&empty_sess_meta)
            .expect_err("empty session_token must be denied");
        assert_eq!(err2.code, lite_plus_server::rpc::PERMISSION_DENIED);
        assert_eq!(err2.message, "This action requires an administrator session");
    }

    // P1-5: LITE_RETURN_ROUTE_BGP_RULE_URL + watcher auto-refresh populates bgp_next_refresh_at & BGP prefix
    {
        let prev_env = std::env::var(
            lite_plus_server::database::return_route::rules::RETURN_ROUTE_BGP_RULE_URL_ENV,
        )
        .ok();
        std::env::set_var(
            lite_plus_server::database::return_route::rules::RETURN_ROUTE_BGP_RULE_URL_ENV,
            format!("http://{addr}/bgp.json"),
        );
        let bgp_tmp = TempDir::new().unwrap();
        let mgr = Arc::new(ReturnRouteRuleManager::new(
            Some(bgp_tmp.path().join("manual.json")),
            Some(bgp_tmp.path().join("bgp.json")),
        ));
        mgr.start_watcher();
        let mut loaded = false;
        for _ in 0..40 {
            let v = mgr.get_view();
            if v.status.bgp_loaded_at.is_some() && v.status.bgp_next_refresh_at.is_some() {
                loaded = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        mgr.stop_watcher();
        match prev_env {
            Some(v) => std::env::set_var(
                lite_plus_server::database::return_route::rules::RETURN_ROUTE_BGP_RULE_URL_ENV,
                v,
            ),
            None => std::env::remove_var(
                lite_plus_server::database::return_route::rules::RETURN_ROUTE_BGP_RULE_URL_ENV,
            ),
        }
        assert!(loaded, "BGP watcher did not auto-refresh on startup");
        assert!(mgr.current().has_prefix("cmin2", "198.51.100.7"));
    }

    // P2-2: Streaming cap rejects oversized FX response > 1 MB
    let fx_err = env
        .state
        .billing
        .refresh_fx(&format!("http://{addr}/big-fx"))
        .await
        .expect_err("expected >1MB FX response to be rejected");
    assert!(
        fx_err.contains("exceeds 1 MB"),
        "unexpected FX cap error: {fx_err}"
    );

    // P2-7: listPingLossNotifications ORDER BY id DESC + full sanitized client_info (token empty)
    let (c1, _) = add_client(&app, &cookie, "ordered-node").await;
    let _ = rpc_call(
        &app,
        Some(&cookie),
        "admin:editClient",
        json!({"uuid": c1, "group": "prod-hk", "tags": "cn2", "weight": 7}),
    )
    .await;
    let pt1 = rpc_call(
        &app,
        Some(&cookie),
        "admin:addPingTask",
        json!({"clients": [c1], "default_on": false, "name": "T1", "target": "1.1.1.1", "type": "icmp", "interval": 60}),
    )
    .await["result"]["task_id"]
        .as_u64()
        .unwrap();
    let pt2 = rpc_call(
        &app,
        Some(&cookie),
        "admin:addPingTask",
        json!({"clients": [c1], "default_on": false, "name": "T2", "target": "8.8.8.8", "type": "icmp", "interval": 60}),
    )
    .await["result"]["task_id"]
        .as_u64()
        .unwrap();
    let _ = rpc_call(
        &app,
        Some(&cookie),
        "admin:addPingLossNotification",
        json!({"client": c1, "task_id": pt1, "enable": true, "loss_enabled": true, "window_seconds": 60, "loss_threshold": 5.0, "minimum_samples": 1, "cooldown_seconds": 300}),
    )
    .await;
    let _ = rpc_call(
        &app,
        Some(&cookie),
        "admin:addPingLossNotification",
        json!({"client": c1, "task_id": pt2, "enable": true, "loss_enabled": true, "window_seconds": 60, "loss_threshold": 5.0, "minimum_samples": 1, "cooldown_seconds": 300}),
    )
    .await;
    let pl_list = rpc_call(&app, Some(&cookie), "admin:listPingLossNotifications", json!({})).await;
    let rows = pl_list["result"].as_array().unwrap();
    assert!(rows.len() >= 2);
    assert!(
        rows[0]["id"].as_u64().unwrap() > rows[1]["id"].as_u64().unwrap(),
        "listPingLossNotifications must be ORDER BY id DESC"
    );
    assert_eq!(rows[0]["client_info"]["group"], json!("prod-hk"));
    assert_eq!(rows[0]["client_info"]["tags"], json!("cn2"));
    assert_eq!(rows[0]["client_info"]["weight"], json!(7));
    assert!(
        rows[0]["client_info"]
            .get("token")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .is_empty(),
        "client_info must not leak token: {}",
        rows[0]["client_info"]
    );

    // P1-3: Legacy 8/35-day traffic metric retention restored to desired after backfill; custom 14d kept
    {
        use lite_plus_server::database::metricstore::{
            METRIC_CPU, METRIC_NET_TOTAL_UP, METRIC_TRAFFIC_DOWN, METRIC_TRAFFIC_UP,
        };
        let store = env.state.metrics.require_store().unwrap();
        let baseline = store
            .get_metric(METRIC_CPU)
            .await
            .unwrap()
            .unwrap()
            .retention_days;
        store.set_metric_retention(METRIC_TRAFFIC_UP, 35).await.unwrap();
        store.set_metric_retention(METRIC_TRAFFIC_DOWN, 8).await.unwrap();
        store.set_metric_retention(METRIC_NET_TOTAL_UP, 14).await.unwrap();

        let ed_tr = rpc_call(
            &app,
            Some(&cookie),
            "admin:editTrafficReportNotifications",
            json!([{
                "client": c1,
                "enable": true,
                "daily": true,
                "weekly": true,
                "monthly": false,
                "include_traffic": true,
                "include_billing": false
            }]),
        )
        .await;
        assert!(ed_tr["error"].is_null(), "editTrafficReportNotifications: {ed_tr}");

        let desired = baseline.max(2);
        assert_eq!(
            store.get_metric(METRIC_TRAFFIC_UP).await.unwrap().unwrap().retention_days,
            desired,
            "legacy 35d must be restored to desired"
        );
        assert_eq!(
            store.get_metric(METRIC_TRAFFIC_DOWN).await.unwrap().unwrap().retention_days,
            desired,
            "legacy 8d must be restored to desired"
        );
        assert_eq!(
            store.get_metric(METRIC_NET_TOTAL_UP).await.unwrap().unwrap().retention_days,
            14,
            "custom 14d retention must be preserved"
        );
        // Ledger rows must have been backfilled for enabled weekly client (8 days)
        let ledger_cnt: i64 = env
            .state
            .db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM traffic_daily_ledgers WHERE client = ?1",
                    rusqlite::params![c1],
                    |r| r.get(0),
                )
            })
            .unwrap();
        assert_eq!(ledger_cnt, 8, "expected 8 backfilled daily ledger rows");
    }

    // P1-1: When metricstore is unavailable, send_daily_traffic_report returns Err and sends 0 fake 0B webhooks
    received.lock().unwrap().clear();
    let _ = env.state.metrics.close().await;
    let rep_err = env
        .state
        .notifier
        .send_daily_traffic_report_now()
        .await
        .expect_err("traffic report must fail when metricstore is unavailable");
    assert!(
        rep_err.contains("compute traffic report:"),
        "expected compute traffic report error, got: {rep_err}"
    );
    assert_eq!(
        received.lock().unwrap().len(),
        0,
        "must NOT send fake 0 B traffic report on error"
    );

    mock_handle.abort();
}
