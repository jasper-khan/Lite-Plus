use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{Duration as ChronoDuration, Utc};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

use lite_plus_server::database::config;
use lite_plus_server::database::dbcore::DbCore;
use lite_plus_server::database::tasks;
use lite_plus_server::protocol::v2;
use lite_plus_server::utils::httpsserver::DirectTlsMarker;
use lite_plus_server::utils::instancekey;
use lite_plus_server::web::remote::{LITE_REMOTE_SESSION_HEADER, LITE_REMOTE_TICKET_HEADER};
use lite_plus_server::web::router::build_router;
use lite_plus_server::web::state::AppState;

fn env_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

struct TestEnvS4 {
    _env_guard: tokio::sync::MutexGuard<'static, ()>,
    _dir: TempDir,
    state: Arc<AppState>,
}

impl TestEnvS4 {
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

    fn create_remote_capable_client(&self, name: &str, online: bool) -> (String, String) {
        let (uuid, token) = self.state.clients.create_client(name).expect("create client");
        let mut info = serde_json::Map::new();
        info.insert("uuid".into(), json!(uuid));
        info.insert("os".into(), json!("Linux"));
        info.insert("arch".into(), json!("amd64"));
        info.insert("ipv4".into(), json!("198.51.100.10"));
        info.insert("ipv6".into(), json!("2001:db8::10"));
        info.insert("remote_protocol".into(), json!(2));
        info.insert("remote_control_enabled".into(), json!(true));
        self.state.clients.save_client_info(info).expect("save info");
        self.state
            .clients
            .set_mcp_capability(&uuid, true, v2::MCP_FULL_VERSION);
        if online {
            self.state.agent_hub.refresh_post_presence(&uuid, false);
        }
        (uuid, token)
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

async fn admin_json(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:28777")
        .header(header::ORIGIN, "http://127.0.0.1:28777")
        .header(header::COOKIE, format!("session_token={cookie}"));
    let req = if let Some(b) = body {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        builder.body(Body::from(b.to_string())).unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let (status, _, bytes) = send_req(app, req).await;
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

async fn rpc_call(app: &Router, cookie: Option<&str>, api_key: Option<&str>, method: &str, params: Value) -> Value {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri("/api/rpc2")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::HOST, "127.0.0.1:28777")
        .header(header::ORIGIN, "http://127.0.0.1:28777");
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, format!("session_token={c}"));
    }
    if let Some(k) = api_key {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {k}"));
    }
    let payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let req = builder.body(Body::from(payload.to_string())).unwrap();
    let (status, _, bytes) = send_req(app, req).await;
    assert_eq!(status, StatusCode::OK, "rpc {method} http status: {status}");
    serde_json::from_slice(&bytes).expect("rpc json")
}

async fn agent_rpc(app: &Router, token: &str, method: &str, params: Value) -> Value {
    let payload = json!({
        "jsonrpc": "2.0",
        "id": "a1",
        "method": method,
        "params": params,
    });
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/clients/v2/rpc")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(payload.to_string()))
        .unwrap();
    let (status, _, bytes) = send_req(app, req).await;
    assert_eq!(status, StatusCode::OK, "agent rpc {method} status: {status}");
    serde_json::from_slice(&bytes).expect("agent rpc json")
}

#[tokio::test]
async fn s4_clipboard_crud_and_batch_delete() {
    let env = TestEnvS4::new().await;
    let app = env.router();
    let cookie = env.login_admin(&app).await;

    let (st, created1) = admin_json(
        &app,
        Method::POST,
        "/api/admin/clipboard",
        &cookie,
        Some(json!({"name": "snippet1", "text": "echo hello", "remark": "r1", "weight": 5})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let id1 = created1["data"]["id"].as_i64().expect("id1");

    let (st, created2) = admin_json(
        &app,
        Method::POST,
        "/api/admin/clipboard",
        &cookie,
        Some(json!({"name": "snippet2", "text": "uname -a", "weight": 10})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let id2 = created2["data"]["id"].as_i64().expect("id2");

    let (st, got) = admin_json(
        &app,
        Method::GET,
        &format!("/api/admin/clipboard/{id1}"),
        &cookie,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(got["data"]["text"], "echo hello");

    let (st, _) = admin_json(
        &app,
        Method::POST,
        &format!("/api/admin/clipboard/{id1}"),
        &cookie,
        Some(json!({"name": "snippet1-edit", "text": "echo world", "weight": 2})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, list) = admin_json(&app, Method::GET, "/api/admin/clipboard", &cookie, None).await;
    assert_eq!(st, StatusCode::OK);
    let arr = list["data"].as_array().expect("list array");
    assert_eq!(arr.len(), 2);
    // Match Go db.Find(&cpList) semantics (no ORDER BY clause)
    assert!(arr
        .iter()
        .any(|item| item["id"] == id1 && item["name"] == "snippet1-edit"));
    assert!(arr.iter().any(|item| item["id"] == id2));

    let (st, _) = admin_json(
        &app,
        Method::POST,
        "/api/admin/clipboard/remove",
        &cookie,
        Some(json!({"ids": [id1, id2]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (_, list_after) = admin_json(&app, Method::GET, "/api/admin/clipboard", &cookie, None).await;
    assert_eq!(list_after["data"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn s4_remotectl_exec_task_results_timeout_and_remote_off_drain() {
    let env = TestEnvS4::new().await;
    let app = env.router();
    let cookie = env.login_admin(&app).await;
    env.state
        .config
        .set(config::API_KEY_KEY, &"test-site-api-key-1234567890")
        .unwrap();

    let (c_online, tok_online) = env.create_remote_capable_client("node-online", true);
    let (c_offline, _) = env.create_remote_capable_client("node-offline", false);

    // 1. API key cannot authorize or exec
    let req_api = Request::builder()
        .method(Method::POST)
        .uri("/api/admin/client/remote/authorize")
        .header(header::AUTHORIZATION, "Bearer test-site-api-key-1234567890")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({"password": "AdminPass123", "scope": "exec", "page_id": "p1"}).to_string()))
        .unwrap();
    let (st_api, _, _) = send_req(&app, req_api).await;
    assert_eq!(st_api, StatusCode::FORBIDDEN);

    let rpc_api = rpc_call(
        &app,
        None,
        Some("test-site-api-key-1234567890"),
        "admin:exec",
        json!({"command": "echo hi", "clients": [c_online], "grant": "x", "page_id": "p1"}),
    )
    .await;
    assert!(rpc_api["error"].is_object());

    // 2. Authorize exec grant; wrong password 5 times triggers 429 rate limit
    let (st_auth, auth_val) = admin_json(
        &app,
        Method::POST,
        "/api/admin/client/remote/authorize",
        &cookie,
        Some(json!({"password": "AdminPass123", "scope": "exec", "page_id": "page-exec"})),
    )
    .await;
    assert_eq!(st_auth, StatusCode::OK, "auth failed: {auth_val}");
    let grant1 = auth_val["data"]["grant"].as_str().unwrap().to_string();

    // 3. Remote management disabled by default -> admin:exec rejects
    let res_off = rpc_call(
        &app,
        Some(&cookie),
        None,
        "admin:exec",
        json!({"command": "echo hi", "clients": [c_online], "grant": grant1, "page_id": "page-exec"}),
    )
    .await;
    assert!(res_off["error"]["message"]
        .as_str()
        .unwrap_or("")
        .contains("未启用远程管理"));

    // 4. Enable allow_remote_management, execute command -> queued for online, offline recorded, grant rotated
    env.state
        .config
        .set(config::ALLOW_REMOTE_MANAGEMENT_KEY, &true)
        .unwrap();
    let res_ok = rpc_call(
        &app,
        Some(&cookie),
        None,
        "admin:exec",
        json!({
            "command": "echo hello-s4",
            "clients": [c_online, c_offline],
            "grant": grant1,
            "page_id": "page-exec"
        }),
    )
    .await;
    assert!(res_ok["error"].is_null(), "exec failed: {res_ok}");
    let task_id = res_ok["result"]["task_id"].as_str().unwrap().to_string();
    let next_grant = res_ok["result"]["next_grant"].as_str().unwrap().to_string();
    assert!(!next_grant.is_empty());
    assert_eq!(res_ok["result"]["queued_clients"].as_array().unwrap().len(), 1);
    assert_eq!(res_ok["result"]["offline_clients"].as_array().unwrap().len(), 1);

    // Reusing old grant fails
    let reuse_old = rpc_call(
        &app,
        Some(&cookie),
        None,
        "admin:exec",
        json!({"command": "echo 2", "clients": [c_online], "grant": grant1, "page_id": "page-exec"}),
    )
    .await;
    assert!(reuse_old["error"].is_object());

    // Agent pulls event via v2/rpc
    let pull = agent_rpc(&app, &tok_online, v2::METHOD_AGENT_PULL, json!({})).await;
    let events = pull["result"]["events"].as_array().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["method"], v2::METHOD_AGENT_EXEC);
    assert_eq!(events[0]["params"]["task_id"], task_id);

    // Agent posts strong task result
    let tr_res = agent_rpc(
        &app,
        &tok_online,
        v2::METHOD_AGENT_TASK_RESULT,
        json!({
            "task_id": task_id,
            "result": "hello-s4\n",
            "exit_code": 0,
            "status": "finished"
        }),
    )
    .await;
    assert!(tr_res["error"].is_null());

    // Weak result later must NOT overwrite strong result
    let _ = agent_rpc(
        &app,
        &tok_online,
        v2::METHOD_AGENT_TASK_RESULT,
        json!({
            "task_id": task_id,
            "result": "execution status unknown",
            "exit_code": -1,
            "status": "interrupted"
        }),
    )
    .await;

    let (st_tr, tr_body) = admin_json(
        &app,
        Method::GET,
        &format!("/api/admin/task/{task_id}/result/{c_online}"),
        &cookie,
        None,
    )
    .await;
    assert_eq!(st_tr, StatusCode::OK);
    assert_eq!(tr_body["data"]["result"], "hello-s4\n");
    assert_eq!(tr_body["data"]["exit_code"], 0);

    // 5. Queue a second exec then turn allow_remote_management=false via admin:editSettings -> drains & marks cancelled
    let res_ok2 = rpc_call(
        &app,
        Some(&cookie),
        None,
        "admin:exec",
        json!({
            "command": "echo cancelled-by-off",
            "clients": [c_online],
            "grant": next_grant,
            "page_id": "page-exec"
        }),
    )
    .await;
    assert!(res_ok2["error"].is_null(), "exec2 failed: {res_ok2}");
    let task_id2 = res_ok2["result"]["task_id"].as_str().unwrap().to_string();

    let off_res = rpc_call(
        &app,
        Some(&cookie),
        None,
        "admin:editSettings",
        json!({"allow_remote_management": false}),
    )
    .await;
    assert!(off_res["error"].is_null(), "editSettings off failed: {off_res}");

    let (_, tr2) = admin_json(
        &app,
        Method::GET,
        &format!("/api/admin/task/{task_id2}/result/{c_online}"),
        &cookie,
        None,
    )
    .await;
    assert_eq!(
        tr2["data"]["result"],
        v2::REMOTE_MANAGEMENT_CLOSED_TASK_RESULT
    );
    assert_eq!(tr2["data"]["exit_code"], -1);

    // 6. Rate limiting: 5 bad passwords -> 6th returns 429
    for _ in 0..5 {
        let (st_bad, _) = admin_json(
            &app,
            Method::POST,
            "/api/admin/client/remote/authorize",
            &cookie,
            Some(json!({"password": "WrongPassword999", "scope": "exec", "page_id": "p-rl"})),
        )
        .await;
        assert_eq!(st_bad, StatusCode::UNAUTHORIZED);
    }
    let (st_rl, _) = admin_json(
        &app,
        Method::POST,
        "/api/admin/client/remote/authorize",
        &cookie,
        Some(json!({"password": "AdminPass123", "scope": "exec", "page_id": "p-rl"})),
    )
    .await;
    assert_eq!(st_rl, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn s4_scheduled_exec_crud_run_now_tick_and_auto_stop() {
    let env = TestEnvS4::new().await;
    let app = env.router();
    let cookie = env.login_admin(&app).await;
    env.state
        .config
        .set(config::ALLOW_REMOTE_MANAGEMENT_KEY, &true)
        .unwrap();

    let (client_uuid, token) = env.create_remote_capable_client("sched-node", true);

    // Authorize exec grant for scheduled exec mutations
    let (st_g, g_val) = admin_json(
        &app,
        Method::POST,
        "/api/admin/client/remote/authorize",
        &cookie,
        Some(json!({"password": "AdminPass123", "scope": "exec", "page_id": "page-sched"})),
    )
    .await;
    assert_eq!(st_g, StatusCode::OK, "auth sched failed: {g_val}");
    let grant1 = g_val["data"]["grant"].as_str().unwrap().to_string();

    // Create scheduled exec (enabled=true, interval 10 min)
    let (st, created) = admin_json(
        &app,
        Method::POST,
        "/api/admin/scheduled-exec",
        &cookie,
        Some(json!({
            "name": "disk-check",
            "command": "df -h",
            "clients": [client_uuid],
            "enabled": true,
            "kind": "interval",
            "interval_minutes": 10,
            "grant": grant1,
            "page_id": "page-sched"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "create sched failed: {created}");
    let sched_id = created["data"]["schedule"]["id"].as_str().unwrap().to_string();
    assert_eq!(created["data"]["schedule"]["enabled"], true);
    let grant2 = created["data"]["next_grant"].as_str().unwrap().to_string();

    // Run now via POST /api/admin/scheduled-exec/{id}/run
    let (st, run_resp) = admin_json(
        &app,
        Method::POST,
        &format!("/api/admin/scheduled-exec/{sched_id}/run"),
        &cookie,
        Some(json!({"grant": grant2, "page_id": "page-sched"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "runNow failed: {run_resp}");
    let run_task_id = run_resp["data"]["run"]["task_id"].as_str().unwrap().to_string();
    assert!(!run_task_id.is_empty());

    // Pull & finish task so busy guard clears
    let pull = agent_rpc(&app, &token, v2::METHOD_AGENT_PULL, json!({})).await;
    assert_eq!(pull["result"]["events"].as_array().unwrap().len(), 1);
    let _ = agent_rpc(
        &app,
        &token,
        v2::METHOD_AGENT_TASK_RESULT,
        json!({"task_id": run_task_id, "result": "ok", "exit_code": 0, "status": "finished"}),
    )
    .await;

    // Force next_run_at into the past and call tick()
    let past = Utc::now() - ChronoDuration::minutes(1);
    let _ = env.state.db.with_conn(|conn| {
        conn.execute(
            "UPDATE scheduled_execs SET next_run_at = ?1 WHERE id = ?2",
            rusqlite::params![lite_plus_server::database::dbcore::format_db_time(past), sched_id],
        )?;
        Ok(())
    });
    env.state.scheduled_exec.tick();

    let (st, runs) = admin_json(
        &app,
        Method::GET,
        &format!("/api/admin/scheduled-exec/{sched_id}/runs"),
        &cookie,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(runs["data"]["runs"].as_array().unwrap().len() >= 2);

    // Turning allow_remote_management=false auto-stops schedule with reason "remote_off"
    let off = rpc_call(
        &app,
        Some(&cookie),
        None,
        "admin:editSettings",
        json!({"allow_remote_management": false}),
    )
    .await;
    assert!(off["error"].is_null());

    let loaded = tasks::get_scheduled_exec(&env.state.db, &sched_id)
        .unwrap()
        .unwrap();
    assert!(!loaded.enabled);
    assert_eq!(loaded.disabled_reason, "remote_off");

    // Re-enable (requires fresh exec grant because remote_off revoked all grants) and verify security stop
    env.state
        .config
        .set(config::ALLOW_REMOTE_MANAGEMENT_KEY, &true)
        .unwrap();
    let (st_g3, g3_val) = admin_json(
        &app,
        Method::POST,
        "/api/admin/client/remote/authorize",
        &cookie,
        Some(json!({"password": "AdminPass123", "scope": "exec", "page_id": "page-sched"})),
    )
    .await;
    assert_eq!(st_g3, StatusCode::OK);
    let grant3 = g3_val["data"]["grant"].as_str().unwrap().to_string();
    let (st_en, en_val) = admin_json(
        &app,
        Method::POST,
        &format!("/api/admin/scheduled-exec/{sched_id}/enabled"),
        &cookie,
        Some(json!({"enabled": true, "grant": grant3, "page_id": "page-sched"})),
    )
    .await;
    assert_eq!(st_en, StatusCode::OK, "re-enable sched failed: {en_val}");

    let owner = loaded.owner_user_uuid.clone();
    env.state.accounts.notify_user_security_changed(&owner);
    let loaded2 = tasks::get_scheduled_exec(&env.state.db, &sched_id)
        .unwrap()
        .unwrap();
    assert!(!loaded2.enabled);
    assert_eq!(loaded2.disabled_reason, "security");
}

// Minimal RFC 6455 client helper over TcpStream for zero-dependency live WS relay testing
struct MiniWs {
    stream: TcpStream,
}

impl MiniWs {
    async fn connect(addr: &str, path: &str, headers: &[(&str, &str)]) -> Self {
        let mut stream = TcpStream::connect(addr).await.expect("tcp connect");
        let key = STANDARD.encode(b"0123456789abcdef");
        let mut req = format!(
            "GET {path} HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
        );
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await.expect("write upgrade");

        let mut resp = Vec::new();
        let mut buf = [0u8; 1];
        while !resp.ends_with(b"\r\n\r\n") {
            let n = stream.read(&mut buf).await.expect("read header");
            assert!(n > 0, "eof during ws handshake");
            resp.push(buf[0]);
        }
        let header_text = String::from_utf8_lossy(&resp);
        assert!(
            header_text.starts_with("HTTP/1.1 101"),
            "ws handshake failed: {header_text}"
        );
        // Verify Sec-WebSocket-Accept
        let mut h = Sha1::new();
        h.update(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes());
        let expected = STANDARD.encode(h.finalize());
        assert!(
            header_text.contains(&expected),
            "missing accept key {expected} in {header_text}"
        );
        Self { stream }
    }

    async fn send_frame(&mut self, opcode: u8, payload: &[u8]) {
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(0x80 | opcode);
        let len = payload.len();
        if len < 126 {
            frame.push(0x80 | (len as u8));
        } else if len <= 65535 {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        self.stream.write_all(&frame).await.expect("write ws frame");
    }

    async fn recv_frame(&mut self) -> Option<(u8, Vec<u8>)> {
        let mut hdr = [0u8; 2];
        if self.stream.read_exact(&mut hdr).await.is_err() {
            return None;
        }
        let opcode = hdr[0] & 0x0f;
        let masked = (hdr[1] & 0x80) != 0;
        let mut len = (hdr[1] & 0x7f) as usize;
        if len == 126 {
            let mut b = [0u8; 2];
            self.stream.read_exact(&mut b).await.ok()?;
            len = u16::from_be_bytes(b) as usize;
        } else if len == 127 {
            let mut b = [0u8; 8];
            self.stream.read_exact(&mut b).await.ok()?;
            len = u64::from_be_bytes(b) as usize;
        }
        let mask = if masked {
            let mut m = [0u8; 4];
            self.stream.read_exact(&mut m).await.ok()?;
            Some(m)
        } else {
            None
        };
        let mut data = vec![0u8; len];
        self.stream.read_exact(&mut data).await.ok()?;
        if let Some(m) = mask {
            for (i, b) in data.iter_mut().enumerate() {
                *b ^= m[i % 4];
            }
        }
        Some((opcode, data))
    }
}

#[tokio::test]
async fn s4_remote_ws_relay_text_ltf1_binary_and_logout_revoke() {
    let env = TestEnvS4::new().await;
    env.state
        .config
        .set(config::ALLOW_REMOTE_MANAGEMENT_KEY, &true)
        .unwrap();
    let (client_uuid, agent_token) = env.create_remote_capable_client("ws-node", true);

    let app = env.router();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    let addr_str = addr.to_string();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });

    let app_oneshot = env.router();
    let cookie = env.login_admin(&app_oneshot).await;

    // 1. Authorize remote grant + create session
    let (st_a, auth_v) = admin_json(
        &app_oneshot,
        Method::POST,
        "/api/admin/client/remote/authorize",
        &cookie,
        Some(json!({"password": "AdminPass123", "scope": "remote", "page_id": "term-1"})),
    )
    .await;
    assert_eq!(st_a, StatusCode::OK);
    let grant = auth_v["data"]["grant"].as_str().unwrap().to_string();

    let (st_s, sess_v) = admin_json(
        &app_oneshot,
        Method::POST,
        "/api/admin/client/remote/session",
        &cookie,
        Some(json!({"uuid": client_uuid, "grant": grant, "page_id": "term-1"})),
    )
    .await;
    assert_eq!(st_s, StatusCode::OK, "create session failed: {sess_v}");
    let session_id = sess_v["data"]["session_id"].as_str().unwrap().to_string();
    let browser_ticket = sess_v["data"]["browser_ticket"].as_str().unwrap().to_string();

    // 2. Connect browser WS and send auth message
    let origin = format!("http://{addr_str}");
    let cookie_hdr = format!("session_token={cookie}");
    let mut browser = MiniWs::connect(
        &addr_str,
        "/api/admin/client/remote",
        &[("Origin", &origin), ("Cookie", &cookie_hdr)],
    )
    .await;
    browser
        .send_frame(
            1,
            json!({"type": "auth", "session_id": session_id, "ticket": browser_ticket})
                .to_string()
                .as_bytes(),
        )
        .await;
    let (op, first_msg) = browser.recv_frame().await.expect("waiting status");
    assert_eq!(op, 1);
    let first_json: Value = serde_json::from_slice(&first_msg).unwrap();
    assert_eq!(first_json["type"], "remote.status");
    assert_eq!(first_json["status"], "waiting");

    // 3. Agent pulls agent.remote.request to obtain agent_ticket
    let pull = agent_rpc(&app_oneshot, &agent_token, v2::METHOD_AGENT_PULL, json!({})).await;
    let evs = pull["result"]["events"].as_array().unwrap();
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0]["method"], v2::METHOD_AGENT_REMOTE);
    assert_eq!(evs[0]["params"]["request_id"], session_id);
    let agent_ticket = evs[0]["params"]["ticket"].as_str().unwrap().to_string();

    // 4. Agent connects to /api/clients/remote
    let auth_hdr = format!("Bearer {agent_token}");
    let mut agent = MiniWs::connect(
        &addr_str,
        "/api/clients/remote",
        &[
            ("Authorization", &auth_hdr),
            (LITE_REMOTE_SESSION_HEADER, &session_id),
            (LITE_REMOTE_TICKET_HEADER, &agent_ticket),
        ],
    )
    .await;

    // 5. Heartbeat from browser must be absorbed (not forwarded to agent); next Text + LTF1 Binary must pass through
    browser
        .send_frame(1, br#"{"type":"heartbeat"}"#)
        .await;
    browser
        .send_frame(1, br#"{"type":"file.write","id":"req1","path":"/tmp/x"}"#)
        .await;
    let (op_a1, msg_a1) = tokio::time::timeout(Duration::from_secs(3), agent.recv_frame())
        .await
        .expect("timeout waiting agent text")
        .expect("agent text frame");
    assert_eq!(op_a1, 1);
    assert!(String::from_utf8_lossy(&msg_a1).contains("file.write"));

    // Send LTF1 binary frame from browser -> agent, and binary reply from agent -> browser
    let mut ltf1 = b"LTF1".to_vec();
    ltf1.extend_from_slice(&[0x01, 0x02, 0x03, 0x04, 0xAA, 0xBB]);
    browser.send_frame(2, &ltf1).await;
    let (op_a2, msg_a2) = tokio::time::timeout(Duration::from_secs(3), agent.recv_frame())
        .await
        .expect("timeout waiting agent bin")
        .expect("agent bin frame");
    assert_eq!(op_a2, 2);
    assert_eq!(msg_a2, ltf1);

    let reply_bin = b"LTF1reply-payload";
    agent.send_frame(2, reply_bin).await;
    let (op_b1, msg_b1) = tokio::time::timeout(Duration::from_secs(3), browser.recv_frame())
        .await
        .expect("timeout waiting browser bin")
        .expect("browser bin frame");
    assert_eq!(op_b1, 2);
    assert_eq!(msg_b1, reply_bin);

    // 6. Logout revokes login session and closes live relay
    let logout_req = Request::builder()
        .method(Method::GET)
        .uri("/api/logout")
        .header(header::COOKIE, &cookie_hdr)
        .body(Body::empty())
        .unwrap();
    let (st_lo, _, _) = send_req(&app_oneshot, logout_req).await;
    assert_eq!(st_lo, StatusCode::FOUND);

    // Agent socket should receive Close or EOF shortly
    let closed_frame = tokio::time::timeout(Duration::from_secs(3), agent.recv_frame()).await;
    match closed_frame {
        Ok(None) | Ok(Some((8, _))) => {}
        other => panic!("expected ws close after logout, got {other:?}"),
    }

    server_handle.abort();
}

#[tokio::test]
async fn s4_mcp_full_oauth_pkce_tools_edit_and_startup_long_term_retention() {
    let env = TestEnvS4::new().await;
    let app = env.router();
    let cookie = env.login_admin(&app).await;
    let (node_uuid, agent_token) = env.create_remote_capable_client("mcp-node", true);
    let (other_uuid, _) = env.create_remote_capable_client("mcp-other", true);

    // 1. When allow_mcp=false, public MCP endpoints return 404 (not SPA fallback)
    for path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-authorization-server",
        "/oauth/register",
        "/mcp",
    ] {
        let req = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header(header::HOST, "127.0.0.1:28777")
            .body(Body::empty())
            .unwrap();
        let (st, _, _) = send_req(&app, req).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "expected 404 when disabled for {path}");
    }

    // 2. Enable allow_remote_management and allow_mcp
    env.state
        .config
        .set(config::ALLOW_REMOTE_MANAGEMENT_KEY, &true)
        .unwrap();
    let (st_s, s_val) = admin_json(
        &app,
        Method::POST,
        "/api/admin/mcp/settings",
        &cookie,
        Some(json!({
            "allow_mcp": true,
            "mcp_default_duration_minutes": 30,
            "mcp_max_duration_minutes": 120,
            "mcp_max_concurrency": 4
        })),
    )
    .await;
    assert_eq!(st_s, StatusCode::OK, "save mcp settings: {s_val}");
    assert_eq!(s_val["data"]["allow_mcp"], true);

    // 3. Well-known discovery
    let req_wk = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/oauth-authorization-server")
        .header(header::HOST, "127.0.0.1:28777")
        .body(Body::empty())
        .unwrap();
    let (st_wk, _, body_wk) = send_req(&app, req_wk).await;
    assert_eq!(st_wk, StatusCode::OK);
    let wk: Value = serde_json::from_slice(&body_wk).unwrap();
    assert_eq!(wk["token_endpoint"], "http://127.0.0.1:28777/oauth/token");

    // 4. Register OAuth client
    let redirect_uri = "http://127.0.0.1:43210/callback";
    let req_reg = Request::builder()
        .method(Method::POST)
        .uri("/oauth/register")
        .header(header::HOST, "127.0.0.1:28777")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"client_name": "s4-test-client", "redirect_uris": [redirect_uri]}).to_string(),
        ))
        .unwrap();
    let (st_reg, _, body_reg) = send_req(&app, req_reg).await;
    assert_eq!(st_reg, StatusCode::CREATED);
    let reg: Value = serde_json::from_slice(&body_reg).unwrap();
    let client_id = reg["client_id"].as_str().unwrap().to_string();

    // Pending placeholder request exists with ready=false
    let (_, reqs_before) = admin_json(
        &app,
        Method::GET,
        "/api/admin/mcp/authorization-requests",
        &cookie,
        None,
    )
    .await;
    assert_eq!(reqs_before["data"]["requests"][0]["ready"], false);

    // 5. GET /oauth/authorize with PKCE S256 upgrades placeholder to ready=true
    let verifier = "s4-verifier-secret-0123456789abcdef0123456789";
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    let challenge = URL_SAFE_NO_PAD.encode(hasher.finalize());
    let auth_url = format!(
        "/oauth/authorize?client_id={}&redirect_uri={}&response_type=code&code_challenge={}&code_challenge_method=S256&state=st1",
        client_id,
        url::form_urlencoded::byte_serialize(redirect_uri.as_bytes()).collect::<String>(),
        challenge
    );
    let req_az = Request::builder()
        .method(Method::GET)
        .uri(&auth_url)
        .header(header::HOST, "127.0.0.1:28777")
        .body(Body::empty())
        .unwrap();
    let (st_az, hdrs_az, _) = send_req(&app, req_az).await;
    assert_eq!(st_az, StatusCode::FOUND);
    let loc = hdrs_az.get(header::LOCATION).unwrap().to_str().unwrap();
    let ar_id = loc
        .split("authorize=")
        .nth(1)
        .expect("authorize query param")
        .to_string();

    // 6. Admin approves short-term lease scoped to node_uuid
    let (st_ap, ap_val) = admin_json(
        &app,
        Method::POST,
        &format!("/api/admin/mcp/authorization-requests/{ar_id}/approve"),
        &cookie,
        Some(json!({
            "password": "AdminPass123",
            "target_uuids": [node_uuid],
            "all_nodes": false,
            "duration_minutes": 30,
            "long_term": false,
            "note": "s4 lease"
        })),
    )
    .await;
    assert_eq!(st_ap, StatusCode::OK, "approve failed: {ap_val}");
    let lease_id = ap_val["data"]["lease_id"].as_str().unwrap().to_string();
    let redir_with_code = ap_val["data"]["redirect_uri"].as_str().unwrap().to_string();
    let parsed_redir = url::Url::parse(&redir_with_code).unwrap();
    let code = parsed_redir
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("code param");

    // 7. Token exchange: wrong verifier fails; right verifier succeeds; replay fails
    let bad_tok_req = Request::builder()
        .method(Method::POST)
        .uri("/oauth/token")
        .header(header::HOST, "127.0.0.1:28777")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "grant_type": "authorization_code",
                "code": code,
                "code_verifier": "wrong-verifier",
                "client_id": client_id,
                "redirect_uri": redirect_uri
            })
            .to_string(),
        ))
        .unwrap();
    let (st_bad_tok, _, _) = send_req(&app, bad_tok_req).await;
    assert_eq!(st_bad_tok, StatusCode::BAD_REQUEST);

    let tok_req = Request::builder()
        .method(Method::POST)
        .uri("/oauth/token")
        .header(header::HOST, "127.0.0.1:28777")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=authorization_code&code={}&code_verifier={}&client_id={}&redirect_uri={}",
            code,
            verifier,
            client_id,
            url::form_urlencoded::byte_serialize(redirect_uri.as_bytes()).collect::<String>()
        )))
        .unwrap();
    let (st_tok, _, body_tok) = send_req(&app, tok_req).await;
    assert_eq!(st_tok, StatusCode::OK, "token exchange: {}", String::from_utf8_lossy(&body_tok));
    let tok: Value = serde_json::from_slice(&body_tok).unwrap();
    let access_token = tok["access_token"].as_str().unwrap().to_string();
    let refresh_token = tok["refresh_token"].as_str().unwrap().to_string();
    assert!(access_token.starts_with("mcp_"));
    assert!(refresh_token.starts_with("mcr_"));

    // 8. MCP JSON-RPC2: GET /mcp -> 405; initialize, tools/list (38 tools), get_authorization, list_agents, get_agent
    let get_mcp = Request::builder()
        .method(Method::GET)
        .uri("/mcp")
        .header(header::HOST, "127.0.0.1:28777")
        .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
        .body(Body::empty())
        .unwrap();
    let (st_get_mcp, hdrs_get_mcp, _) = send_req(&app, get_mcp).await;
    assert_eq!(st_get_mcp, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(hdrs_get_mcp.get(header::ALLOW).unwrap(), "POST, OPTIONS");

    let mcp_call = |body: Value| {
        let app_c = app.clone();
        let tok_c = access_token.clone();
        async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::HOST, "127.0.0.1:28777")
                .header(header::AUTHORIZATION, format!("Bearer {tok_c}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            let (st, _, bytes) = send_req(&app_c, req).await;
            let val = serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null);
            (st, val)
        }
    };

    // Notification-only returns 202 Accepted
    let (st_notif, _) = mcp_call(json!({"jsonrpc": "2.0", "method": "notifications/initialized"})).await;
    assert_eq!(st_notif, StatusCode::ACCEPTED);

    let (st_init, init_v) = mcp_call(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"})).await;
    assert_eq!(st_init, StatusCode::OK);
    assert_eq!(init_v["result"]["protocolVersion"], "2025-11-25");

    let (_, list_v) = mcp_call(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})).await;
    assert_eq!(list_v["result"]["tools"].as_array().unwrap().len(), 38);

    // list_agents only returns authorized node_uuid (not other_uuid)
    let (_, agents_v) = mcp_call(json!({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "list_agents", "arguments": {"q": "198.51.100.10"}}
    }))
    .await;
    assert_eq!(agents_v["result"]["isError"], false);
    let agents_arr = agents_v["result"]["structuredContent"]["agents"].as_array().unwrap();
    assert_eq!(agents_arr.len(), 1);
    assert_eq!(agents_arr[0]["uuid"], node_uuid);

    // Unauthorized node fails get_agent
    let (_, unauth_v) = mcp_call(json!({
        "jsonrpc": "2.0", "id": 4, "method": "tools/call",
        "params": {"name": "get_agent", "arguments": {"agent_uuid": other_uuid}}
    }))
    .await;
    assert_eq!(unauth_v["result"]["isError"], true);

    // 9. MCP exec + idempotency reuse + conflict + agent taskResult + read_output
    let (_, exec_v) = mcp_call(json!({
        "jsonrpc": "2.0", "id": 5, "method": "tools/call",
        "params": {"name": "exec", "arguments": {
            "agent_uuid": node_uuid,
            "command": "echo mcp-hello",
            "idempotency_key": "idem-exec-1"
        }}
    }))
    .await;
    assert_eq!(exec_v["result"]["isError"], false, "mcp exec: {exec_v}");
    let op_id = exec_v["result"]["structuredContent"]["operation_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Idempotent conflict with different command
    let (_, conflict_v) = mcp_call(json!({
        "jsonrpc": "2.0", "id": 6, "method": "tools/call",
        "params": {"name": "exec", "arguments": {
            "agent_uuid": node_uuid,
            "command": "echo DIFFERENT",
            "idempotency_key": "idem-exec-1"
        }}
    }))
    .await;
    assert_eq!(conflict_v["result"]["isError"], true);

    // Agent pulls agent.mcp.exec and returns taskResult
    let pull = agent_rpc(&app, &agent_token, v2::METHOD_AGENT_PULL, json!({})).await;
    let evs = pull["result"]["events"].as_array().unwrap();
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0]["method"], v2::METHOD_AGENT_MCP_EXEC);
    assert_eq!(evs[0]["params"]["operation_id"], op_id);

    let _ = agent_rpc(
        &app,
        &agent_token,
        v2::METHOD_AGENT_TASK_RESULT,
        json!({"task_id": op_id, "result": "mcp-hello\n", "exit_code": 0, "status": "finished"}),
    )
    .await;

    let (_, out_v) = mcp_call(json!({
        "jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": {"name": "read_output", "arguments": {"operation_id": op_id}}
    }))
    .await;
    assert_eq!(out_v["result"]["structuredContent"]["stdout"], "mcp-hello\n");
    assert_eq!(out_v["result"]["structuredContent"]["done"], true);

    // 10. file_upload_chunk validation rejects empty / invalid base64
    let (_, bad_chunk) = mcp_call(json!({
        "jsonrpc": "2.0", "id": 8, "method": "tools/call",
        "params": {"name": "file_upload_chunk", "arguments": {
            "agent_uuid": node_uuid,
            "upload_id": "up1",
            "data": "!!!not-base64!!!",
            "offset": 0
        }}
    }))
    .await;
    assert_eq!(bad_chunk["result"]["isError"], true);

    // 11. Online lease update to long_term=true interrupts pending work WITHOUT agent.mcp.revoke
    let (st_upd, upd_v) = admin_json(
        &app,
        Method::POST,
        &format!("/api/admin/mcp/leases/{lease_id}"),
        &cookie,
        Some(json!({
            "password": "AdminPass123",
            "long_term": true,
            "note": "upgraded-long-term"
        })),
    )
    .await;
    assert_eq!(st_upd, StatusCode::OK, "update lease: {upd_v}");
    assert_eq!(upd_v["data"]["long_term"], true);

    // Verify no agent.mcp.revoke event was queued
    let pull_after_upd = agent_rpc(&app, &agent_token, v2::METHOD_AGENT_PULL, json!({})).await;
    assert!(pull_after_upd["result"]["events"]
        .as_array()
        .unwrap()
        .iter()
        .all(|e| e["method"] != v2::METHOD_AGENT_MCP_REVOKE));

    // 12. Startup invalidate_active_leases preserves long_term=true lease
    env.state.mcp.invalidate_active_leases().unwrap();
    assert!(env.state.mcp.load_live_lease(&lease_id, Utc::now()).is_ok());

    // 13. Refresh token rotation works, then revoke via /oauth/revoke invalidates family
    let ref_req = Request::builder()
        .method(Method::POST)
        .uri("/oauth/token")
        .header(header::HOST, "127.0.0.1:28777")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "grant_type": "refresh_token",
                "refresh_token": refresh_token,
                "client_id": client_id
            })
            .to_string(),
        ))
        .unwrap();
    let (st_ref, _, body_ref) = send_req(&app, ref_req).await;
    assert_eq!(st_ref, StatusCode::OK);
    let ref_v: Value = serde_json::from_slice(&body_ref).unwrap();
    let access2 = ref_v["access_token"].as_str().unwrap().to_string();
    assert!(access2.starts_with("mcp_"));

    let rev_req = Request::builder()
        .method(Method::POST)
        .uri("/oauth/revoke")
        .header(header::HOST, "127.0.0.1:28777")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({"token": access2}).to_string()))
        .unwrap();
    let (st_rev, _, _) = send_req(&app, rev_req).await;
    assert_eq!(st_rev, StatusCode::OK);
    assert!(env.state.mcp.load_live_lease(&lease_id, Utc::now()).is_err());

    // 14. Purge inactive history cleans up revoked lease
    let (st_pg, pg_v) = admin_json(
        &app,
        Method::POST,
        "/api/admin/mcp/history/purge",
        &cookie,
        Some(json!({})),
    )
    .await;
    assert_eq!(st_pg, StatusCode::OK);
    assert!(pg_v["data"]["deleted"].as_u64().unwrap() >= 1);
}

#[tokio::test]
async fn s4_mcp_direct_tls_discovery_authorize_challenge_and_settings() {
    let env = TestEnvS4::new().await;
    let app = env.router();
    let cookie = env.login_admin(&app).await;
    env.state
        .config
        .set(config::ALLOW_REMOTE_MANAGEMENT_KEY, &true)
        .unwrap();
    env.state.config.set(config::ALLOW_MCP_KEY, &true).unwrap();

    let host = "mcp.example.com:8443";
    let expected_base = format!("https://{host}");
    let expected_resource = format!("{expected_base}/mcp");

    // 1. Protected resource discovery (both paths) under DirectTlsMarker
    for path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let mut req = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header(header::HOST, host)
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(DirectTlsMarker);
        let (st, _, bytes) = send_req(&app, req).await;
        assert_eq!(st, StatusCode::OK, "path {path}");
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["resource"], expected_resource, "path {path}");
        assert_eq!(v["authorization_servers"], json!([expected_base]), "path {path}");
    }

    // 2. Authorization server discovery under DirectTlsMarker
    let mut req_as = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/oauth-authorization-server")
        .header(header::HOST, host)
        .body(Body::empty())
        .unwrap();
    req_as.extensions_mut().insert(DirectTlsMarker);
    let (st_as, _, bytes_as) = send_req(&app, req_as).await;
    assert_eq!(st_as, StatusCode::OK);
    let v_as: Value = serde_json::from_slice(&bytes_as).unwrap();
    assert_eq!(v_as["issuer"], expected_base);
    assert_eq!(v_as["authorization_endpoint"], format!("{expected_base}/oauth/authorize"));
    assert_eq!(v_as["token_endpoint"], format!("{expected_base}/oauth/token"));
    assert_eq!(v_as["registration_endpoint"], format!("{expected_base}/oauth/register"));
    assert_eq!(v_as["revocation_endpoint"], format!("{expected_base}/oauth/revoke"));

    // 3. Register client & verify /oauth/authorize accepts https:// resource and rejects http:// under DirectTlsMarker
    let redirect_uri = "http://127.0.0.1:43211/cb";
    let mut req_reg = Request::builder()
        .method(Method::POST)
        .uri("/oauth/register")
        .header(header::HOST, host)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"client_name": "tls-client", "redirect_uris": [redirect_uri]}).to_string(),
        ))
        .unwrap();
    req_reg.extensions_mut().insert(DirectTlsMarker);
    let (st_reg, _, body_reg) = send_req(&app, req_reg).await;
    assert_eq!(st_reg, StatusCode::CREATED);
    let client_id = serde_json::from_slice::<Value>(&body_reg).unwrap()["client_id"]
        .as_str()
        .unwrap()
        .to_string();

    let mut hasher = Sha256::new();
    hasher.update(b"tls-verifier-0123456789abcdef0123456789abcdef");
    let challenge = URL_SAFE_NO_PAD.encode(hasher.finalize());
    let enc_redir: String = url::form_urlencoded::byte_serialize(redirect_uri.as_bytes()).collect();
    let enc_https_res: String =
        url::form_urlencoded::byte_serialize(expected_resource.as_bytes()).collect();
    let enc_http_res: String =
        url::form_urlencoded::byte_serialize(format!("http://{host}/mcp").as_bytes()).collect();

    let mut req_az_ok = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/oauth/authorize?client_id={client_id}&redirect_uri={enc_redir}&response_type=code&code_challenge={challenge}&code_challenge_method=S256&resource={enc_https_res}&state=ok"
        ))
        .header(header::HOST, host)
        .body(Body::empty())
        .unwrap();
    req_az_ok.extensions_mut().insert(DirectTlsMarker);
    let (st_ok, hdrs_ok, _) = send_req(&app, req_az_ok).await;
    assert_eq!(st_ok, StatusCode::FOUND);
    let loc_ok = hdrs_ok.get(header::LOCATION).unwrap().to_str().unwrap();
    assert!(
        loc_ok.contains("authorize="),
        "expected authorize redirect under DirectTlsMarker, got {loc_ok}"
    );

    let mut req_az_bad = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/oauth/authorize?client_id={client_id}&redirect_uri={enc_redir}&response_type=code&code_challenge={challenge}&code_challenge_method=S256&resource={enc_http_res}&state=bad"
        ))
        .header(header::HOST, host)
        .body(Body::empty())
        .unwrap();
    req_az_bad.extensions_mut().insert(DirectTlsMarker);
    let (st_bad, hdrs_bad, _) = send_req(&app, req_az_bad).await;
    assert_eq!(st_bad, StatusCode::FOUND);
    let loc_bad = hdrs_bad.get(header::LOCATION).unwrap().to_str().unwrap();
    assert!(
        loc_bad.contains("error=invalid_target"),
        "expected invalid_target for http resource under DirectTlsMarker, got {loc_bad}"
    );

    // 4. GET /mcp and POST /mcp unauthenticated 401 challenge advertises https:// resource_metadata
    let expected_meta = format!(
        "resource_metadata=\"{expected_base}/.well-known/oauth-protected-resource/mcp\""
    );
    for method in [Method::GET, Method::POST] {
        let mut req_mcp = Request::builder()
            .method(method.clone())
            .uri("/mcp")
            .header(header::HOST, host)
            .body(Body::empty())
            .unwrap();
        req_mcp.extensions_mut().insert(DirectTlsMarker);
        let (st_c, hdrs_c, _) = send_req(&app, req_mcp).await;
        assert_eq!(st_c, StatusCode::UNAUTHORIZED, "method {method}");
        let www = hdrs_c
            .get(header::WWW_AUTHENTICATE)
            .expect("www-authenticate")
            .to_str()
            .unwrap();
        assert!(www.contains(&expected_meta), "method {method} www={www}");
    }

    // 5. GET & POST /api/admin/mcp/settings return https:// endpoint under DirectTlsMarker
    let mut req_get_s = Request::builder()
        .method(Method::GET)
        .uri("/api/admin/mcp/settings")
        .header(header::HOST, host)
        .header(header::COOKIE, format!("session_token={cookie}"))
        .body(Body::empty())
        .unwrap();
    req_get_s.extensions_mut().insert(DirectTlsMarker);
    let (st_gs, _, bytes_gs) = send_req(&app, req_get_s).await;
    assert_eq!(st_gs, StatusCode::OK);
    let v_gs: Value = serde_json::from_slice(&bytes_gs).unwrap();
    assert_eq!(v_gs["data"]["endpoint"], expected_resource);

    let mut req_post_s = Request::builder()
        .method(Method::POST)
        .uri("/api/admin/mcp/settings")
        .header(header::HOST, host)
        .header(header::ORIGIN, &expected_base)
        .header(header::COOKIE, format!("session_token={cookie}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({"allow_mcp": true}).to_string()))
        .unwrap();
    req_post_s.extensions_mut().insert(DirectTlsMarker);
    let (st_ps, _, bytes_ps) = send_req(&app, req_post_s).await;
    assert_eq!(st_ps, StatusCode::OK);
    let v_ps: Value = serde_json::from_slice(&bytes_ps).unwrap();
    assert_eq!(v_ps["data"]["endpoint"], expected_resource);

    // 6. Without DirectTlsMarker, spoofed X-Forwarded-Proto from public peer remains http://
    let mut req_pub = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/oauth-protected-resource")
        .header(header::HOST, host)
        .header("x-forwarded-proto", "https")
        .body(Body::empty())
        .unwrap();
    req_pub
        .extensions_mut()
        .insert(ConnectInfo("203.0.113.5:1234".parse::<std::net::SocketAddr>().unwrap()));
    let (st_pub, _, bytes_pub) = send_req(&app, req_pub).await;
    assert_eq!(st_pub, StatusCode::OK);
    let v_pub: Value = serde_json::from_slice(&bytes_pub).unwrap();
    assert_eq!(v_pub["resource"], format!("http://{host}/mcp"));
}

#[tokio::test]
async fn s4_scheduled_exec_fire_bind_failure_does_not_record_dangling_run() {
    let env = TestEnvS4::new().await;
    let app = env.router();
    let cookie = env.login_admin(&app).await;
    env.state
        .config
        .set(config::ALLOW_REMOTE_MANAGEMENT_KEY, &true)
        .unwrap();

    let (client_uuid, _) = env.create_remote_capable_client("bind-fail-node", true);
    let (st_g, g_val) = admin_json(
        &app,
        Method::POST,
        "/api/admin/client/remote/authorize",
        &cookie,
        Some(json!({"password": "AdminPass123", "scope": "exec", "page_id": "page-bf"})),
    )
    .await;
    assert_eq!(st_g, StatusCode::OK);
    let grant = g_val["data"]["grant"].as_str().unwrap().to_string();

    let (st_c, created) = admin_json(
        &app,
        Method::POST,
        "/api/admin/scheduled-exec",
        &cookie,
        Some(json!({
            "name": "bind-fail-job",
            "command": "echo test",
            "clients": [client_uuid],
            "enabled": true,
            "kind": "interval",
            "interval_minutes": 10,
            "grant": grant,
            "page_id": "page-bf"
        })),
    )
    .await;
    assert_eq!(st_c, StatusCode::OK);
    let sched_id = created["data"]["schedule"]["id"].as_str().unwrap().to_string();

    // Abort INSERT INTO scheduled_exec_runs ONLY while the task row still exists (i.e. inside bind).
    // After bind fails, dispatch deletes the task; if fire wrongly fell back to record_run,
    // the trigger would no longer fire and a dangling run referencing the deleted task would be inserted.
    env.state
        .db
        .with_conn(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER fail_bind_when_task_exists
                 BEFORE INSERT ON scheduled_exec_runs
                 WHEN EXISTS (SELECT 1 FROM tasks WHERE task_id = NEW.task_id)
                 BEGIN
                     SELECT RAISE(ABORT, 'simulated bind failure');
                 END;",
            )?;
            let past = Utc::now() - ChronoDuration::minutes(1);
            conn.execute(
                "UPDATE scheduled_execs SET next_run_at = ?1 WHERE id = ?2",
                rusqlite::params![lite_plus_server::database::dbcore::format_db_time(past), sched_id],
            )?;
            Ok(())
        })
        .unwrap();

    env.state.scheduled_exec.tick();

    let runs = tasks::list_scheduled_exec_runs(&env.state.db, &sched_id, 20).unwrap();
    assert!(
        runs.is_empty(),
        "fire must not insert a dangling scheduled_exec_run after bind failure: {runs:?}"
    );
    let remaining_tasks: i64 = env
        .state
        .db
        .with_conn(|conn| conn.query_row("SELECT COUNT(*) FROM tasks", [], |r| r.get(0)))
        .unwrap();
    assert_eq!(remaining_tasks, 0, "failed bind must delete its created task");

    // Sanity-check the trigger itself: an insert referencing a deleted/absent task_id must succeed
    // (proving a regression that falls back to record_run after delete_task would be caught).
    tasks::insert_scheduled_exec_run(
        &env.state.db,
        &lite_plus_server::database::models::ScheduledExecRun {
            id: "probe_dangling_ok".to_string(),
            schedule_id: sched_id,
            task_id: "absent_task_id".to_string(),
            status: "failed".to_string(),
            note: "create_failed".to_string(),
            sent: 0,
            queued: 0,
            offline: 0,
            failed: 0,
            started_at: Utc::now(),
        },
    )
    .expect("trigger must allow inserts once task_id no longer exists in tasks");
}

#[tokio::test]
async fn s4_mcp_file_tool_idempotent_replay_returns_immediately() {
    let env = TestEnvS4::new().await;
    let app = env.router();
    let cookie = env.login_admin(&app).await;
    let (node_uuid, agent_token) = env.create_remote_capable_client("file-replay-node", true);
    env.state
        .config
        .set(config::ALLOW_REMOTE_MANAGEMENT_KEY, &true)
        .unwrap();
    env.state.config.set(config::ALLOW_MCP_KEY, &true).unwrap();

    // Register, authorize, approve, and exchange token
    let redirect_uri = "http://127.0.0.1:43212/cb";
    let req_reg = Request::builder()
        .method(Method::POST)
        .uri("/oauth/register")
        .header(header::HOST, "127.0.0.1:28777")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"client_name": "file-client", "redirect_uris": [redirect_uri]}).to_string(),
        ))
        .unwrap();
    let (_, _, body_reg) = send_req(&app, req_reg).await;
    let client_id = serde_json::from_slice::<Value>(&body_reg).unwrap()["client_id"]
        .as_str()
        .unwrap()
        .to_string();

    let verifier = "file-replay-verifier-0123456789abcdef0123456789";
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    let challenge = URL_SAFE_NO_PAD.encode(hasher.finalize());
    let enc_redir: String = url::form_urlencoded::byte_serialize(redirect_uri.as_bytes()).collect();
    let req_az = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/oauth/authorize?client_id={client_id}&redirect_uri={enc_redir}&response_type=code&code_challenge={challenge}&code_challenge_method=S256&state=f1"
        ))
        .header(header::HOST, "127.0.0.1:28777")
        .body(Body::empty())
        .unwrap();
    let (_, hdrs_az, _) = send_req(&app, req_az).await;
    let ar_id = hdrs_az
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .split("authorize=")
        .nth(1)
        .unwrap()
        .to_string();

    let (st_ap, ap_val) = admin_json(
        &app,
        Method::POST,
        &format!("/api/admin/mcp/authorization-requests/{ar_id}/approve"),
        &cookie,
        Some(json!({
            "password": "AdminPass123",
            "target_uuids": [node_uuid],
            "all_nodes": false,
            "duration_minutes": 30,
            "long_term": false
        })),
    )
    .await;
    assert_eq!(st_ap, StatusCode::OK);
    let parsed_redir = url::Url::parse(ap_val["data"]["redirect_uri"].as_str().unwrap()).unwrap();
    let code = parsed_redir
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .unwrap();

    let req_tok = Request::builder()
        .method(Method::POST)
        .uri("/oauth/token")
        .header(header::HOST, "127.0.0.1:28777")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "grant_type": "authorization_code",
                "code": code,
                "code_verifier": verifier,
                "client_id": client_id,
                "redirect_uri": redirect_uri
            })
            .to_string(),
        ))
        .unwrap();
    let (_, _, body_tok) = send_req(&app, req_tok).await;
    let access_token = serde_json::from_slice::<Value>(&body_tok).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    let call_file_mkdir = |req_id: u64| {
        let app_c = app.clone();
        let tok_c = access_token.clone();
        let node_c = node_uuid.clone();
        async move {
            let body = json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {
                    "name": "file_mkdir",
                    "arguments": {
                        "agent_uuid": node_c,
                        "path": "/tmp/mcp-idem-dir",
                        "idempotency_key": "idem-mkdir-1"
                    }
                }
            });
            let req = Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::HOST, "127.0.0.1:28777")
                .header(header::AUTHORIZATION, format!("Bearer {tok_c}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            let (st, _, bytes) = send_req(&app_c, req).await;
            assert_eq!(st, StatusCode::OK);
            serde_json::from_slice::<Value>(&bytes).unwrap()
        }
    };

    // Spawn mock agent responder that pulls agent.mcp.file and completes it via agent.taskResult
    let app_agent = app.clone();
    let tok_agent = agent_token.clone();
    let responder = tokio::spawn(async move {
        let pull_params = json!({
            "capabilities": [v2::CAPABILITY_MCP_FULL],
            "capability_versions": {
                v2::CAPABILITY_MCP_FULL: v2::MCP_FULL_VERSION
            }
        });
        for _ in 0..40 {
            let pull = agent_rpc(&app_agent, &tok_agent, v2::METHOD_AGENT_PULL, pull_params.clone()).await;
            let evs = pull["result"]["events"].as_array().cloned().unwrap_or_default();
            if let Some(ev) = evs.iter().find(|e| e["method"] == v2::METHOD_AGENT_MCP_FILE) {
                let op_id = ev["params"]["operation_id"].as_str().unwrap().to_string();
                let _ = agent_rpc(
                    &app_agent,
                    &tok_agent,
                    v2::METHOD_AGENT_TASK_RESULT,
                    json!({
                        "task_id": op_id,
                        "result": "{\"created\":true}",
                        "exit_code": 0,
                        "status": "finished"
                    }),
                )
                .await;
                return op_id;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("agent never received agent.mcp.file");
    });

    let first = tokio::time::timeout(Duration::from_secs(5), call_file_mkdir(1))
        .await
        .expect("first file_mkdir timed out");
    let expected_op_id = responder.await.unwrap();
    assert_eq!(first["result"]["isError"], false, "first={first}");
    assert_eq!(
        first["result"]["structuredContent"]["operation_id"],
        expected_op_id
    );
    assert_eq!(
        first["result"]["structuredContent"]["result"]["created"],
        true
    );

    // Replay twice: must return immediately (< 2s) with same operation_id and result
    for id in [2u64, 3u64] {
        let replay = tokio::time::timeout(Duration::from_secs(2), call_file_mkdir(id))
            .await
            .expect("replayed file_mkdir should not block");
        assert_eq!(replay["result"]["isError"], false, "replay={replay}");
        assert_eq!(
            replay["result"]["structuredContent"]["operation_id"],
            expected_op_id
        );
        assert_eq!(replay["result"]["structuredContent"]["status"], "succeeded");
        assert_eq!(
            replay["result"]["structuredContent"]["result"]["created"],
            true
        );
    }
}
