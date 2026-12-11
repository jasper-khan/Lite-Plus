use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{Duration as ChronoDuration, TimeZone, Utc};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sha1::{Digest, Sha1};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

use lite_plus_server::database::config;
use lite_plus_server::database::dbcore::DbCore;
use lite_plus_server::database::firewall as fwstore;
use lite_plus_server::database::models::{
    ClientFirewallIntent, ProtectionBan, ProtectionGroup, ProtectionGroupLeave,
    ProtectionGroupMember, ProtectionUpgradeOp,
};
use lite_plus_server::database::protection as protstore;
use lite_plus_server::protocol::v2;
use lite_plus_server::utils::instancekey;
use lite_plus_server::web::firewall;
use lite_plus_server::web::protection;
use lite_plus_server::web::router::build_router;
use lite_plus_server::web::state::AppState;

fn env_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

struct TestEnvS5 {
    _env_guard: tokio::sync::MutexGuard<'static, ()>,
    _dir: TempDir,
    state: Arc<AppState>,
}

impl TestEnvS5 {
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
            .config
            .set(config::ALLOW_REMOTE_MANAGEMENT_KEY, &true)
            .expect("enable remote management");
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

    async fn issue_grant(&self, app: &Router, cookie: &str, page_id: &str) -> String {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/admin/client/remote/authorize")
            .header(header::HOST, "localhost")
            .header(header::ORIGIN, "http://localhost")
            .header(header::COOKIE, format!("session_token={cookie}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "password": "AdminPass123",
                    "scope": "exec",
                    "page_id": page_id
                })
                .to_string(),
            ))
            .unwrap();
        let (status, _, body) = send_req(app, req).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "authorize failed: {}",
            String::from_utf8_lossy(&body)
        );
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        parsed["data"]["grant"]
            .as_str()
            .expect("grant token")
            .to_string()
    }

    fn create_s5_client(&self, name: &str, online: bool) -> (String, String) {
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
            .set_firewall_capability(&uuid, true, v2::FIREWALL_VERSION);
        self.state
            .clients
            .set_protection_capability(&uuid, true, v2::SERVICE_PROTECTION_VERSION);
        if online {
            self.state.agent_hub.refresh_post_presence(&uuid, false);
        }
        (uuid, token)
    }

    async fn agent_rpc(&self, app: &Router, token: &str, method: &str, params: Value) -> Value {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/clients/v2/rpc")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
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
            "agent rpc {method} failed: {}",
            String::from_utf8_lossy(&body)
        );
        serde_json::from_slice(&body).unwrap()
    }

    async fn admin_json(
        &self,
        app: &Router,
        cookie: &str,
        method: Method,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::COOKIE, format!("session_token={cookie}"));
        let body = if let Some(v) = body {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(v.to_string())
        } else {
            Body::empty()
        };
        let (status, _, raw) = send_req(app, builder.body(body).unwrap()).await;
        let val: Value = serde_json::from_slice(&raw)
            .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&raw) }));
        (status, val)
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

async fn poll_event_method(
    state: &AppState,
    uuid: &str,
    method: &str,
) -> v2::Event {
    for _ in 0..100 {
        let events = state.agent_hub.take_v2_events(uuid, &[], 0);
        if let Some(ev) = events.into_iter().find(|e| e.method == method) {
            state.agent_hub.ack_v2_events(uuid, &[ev.id.clone()]);
            return ev;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for v2 event {method} on {uuid}");
}

// ============================================================================
// 1. Firewall validation, normalization & paired-policy healing
// ============================================================================

#[tokio::test]
async fn s5_firewall_validation_and_policy_rules() {
    // Reject dual stack & bad rule IDs
    assert!(firewall::normalize_rule(v2::FirewallRule {
        action: "allow".into(),
        protocol: "tcp".into(),
        port: "443".into(),
        stack: "dual".into(),
        ..Default::default()
    })
    .is_err());

    for bad_id in ["rule with spaces", "rule;drop", "../evil", "a\nb"] {
        assert!(firewall::normalize_rule(v2::FirewallRule {
            id: bad_id.into(),
            action: "allow".into(),
            protocol: "tcp".into(),
            port: "443".into(),
            stack: "v4".into(),
            ..Default::default()
        })
        .is_err());
    }

    // Stack/source mismatch vs CIDR normalization
    assert!(firewall::normalize_rule(v2::FirewallRule {
        action: "allow".into(),
        protocol: "tcp".into(),
        port: "443".into(),
        source: "2001:db8::/32".into(),
        stack: "v4".into(),
        ..Default::default()
    })
    .is_err());

    let r = firewall::normalize_rule(v2::FirewallRule {
        action: "allow".into(),
        protocol: "tcp".into(),
        port: "80-90".into(),
        source: "10.0.0.1".into(),
        stack: "ipv4".into(),
        ..Default::default()
    })
    .expect("valid v4 rule");
    assert_eq!(r.stack, "v4");
    assert_eq!(r.source, "10.0.0.1/32");
    assert_eq!(r.port, "80-90");

    // Duplicate identity rejected
    assert!(firewall::normalize_intent(v2::FirewallIntent {
        rules: vec![
            v2::FirewallRule {
                action: "allow".into(),
                protocol: "tcp".into(),
                port: "32688".into(),
                stack: "v4".into(),
                ..Default::default()
            },
            v2::FirewallRule {
                action: "deny".into(),
                protocol: "tcp".into(),
                port: "32688".into(),
                source: "*".into(),
                stack: "v4".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    })
    .is_err());

    // Expand `both`, drop `keep`, unify paired policy, sort by priority then id
    let intent = firewall::normalize_intent(v2::FirewallIntent {
        default_deny4: true,
        block_ping6: true,
        ssh_port: " 2222 ".into(),
        omit_keep: vec![" SSH ".into(), "ssh".into(), "RDP".into()],
        rules: vec![
            v2::FirewallRule {
                origin: v2::FIREWALL_ORIGIN_KEEP.into(),
                action: "allow".into(),
                protocol: "tcp".into(),
                port: "22".into(),
                stack: "v4".into(),
                ..Default::default()
            },
            v2::FirewallRule {
                id: "b".into(),
                enabled: true,
                action: "allow".into(),
                protocol: "both".into(),
                port: "53".into(),
                stack: "v4".into(),
                priority: 200,
                ..Default::default()
            },
            v2::FirewallRule {
                id: "a".into(),
                enabled: true,
                action: "allow".into(),
                protocol: "tcp".into(),
                port: "80".into(),
                stack: "v4".into(),
                priority: 50,
                ..Default::default()
            },
        ],
        ..Default::default()
    })
    .expect("normalize intent");
    assert!(intent.default_deny4 && intent.default_deny6);
    assert!(intent.block_ping4 && intent.block_ping6);
    assert_eq!(intent.ssh_port, "2222");
    assert_eq!(intent.omit_keep, vec!["ssh", "rdp"]);
    assert_eq!(intent.rules.len(), 3);
    assert_eq!(intent.rules[0].id, "a");

    // Reported stacks & host stack checks
    assert_eq!(firewall::reported_stacks("127.0.0.1", "fe80::1"), (false, false));
    assert_eq!(
        firewall::reported_stacks("203.0.113.9", "2001:db8::9"),
        (true, true)
    );
    assert!(firewall::check_inbound_host_stack("ipv6", "203.0.113.9", "").is_err());
    assert!(firewall::check_inbound_host_stack("dual", "203.0.113.9", "2001:db8::9").is_ok());

    // Keep rules beside sourced allow
    let keep = firewall::rewrite_keep_ssh(Vec::new(), "22", true, false);
    let view = firewall::attach_keep_rules(
        v2::FirewallIntent {
            default_deny4: true,
            rules: vec![v2::FirewallRule {
                enabled: true,
                action: "allow".into(),
                protocol: "tcp".into(),
                port: "22".into(),
                source: "198.51.100.0/24".into(),
                stack: "v4".into(),
                origin: v2::FIREWALL_ORIGIN_WEB.into(),
                ..Default::default()
            }],
            ..Default::default()
        },
        keep,
    );
    assert_eq!(view.rules.len(), 2);
    assert_eq!(view.rules[0].origin, v2::FIREWALL_ORIGIN_KEEP);

    // Owned host noise filter & default deny conflict
    let cleaned = firewall::drop_owned_host_noise(vec![
        v2::FirewallHostRule {
            key: "meta".into(),
            raw: "type filter hook input priority -1; policy accept;".into(),
            ..Default::default()
        },
        v2::FirewallHostRule {
            key: "plus".into(),
            raw: "jump LITE_PLUS".into(),
            ..Default::default()
        },
        v2::FirewallHostRule {
            key: "ssh".into(),
            raw: "tcp dport 22 accept".into(),
            adoptable: true,
            port: "22".into(),
            ..Default::default()
        },
    ]);
    assert_eq!(cleaned.len(), 1);
    assert_eq!(cleaned[0].key, "ssh");
    assert!(!firewall::default_deny_conflict("ufw", &["ufw".into()]));
    assert!(firewall::default_deny_conflict("nft", &["ufw".into()]));

    // Heal paired policy updates real columns in SQLite (unlike Go's column typo bug)
    let env = TestEnvS5::new().await;
    let mut row = ClientFirewallIntent {
        client: "c-heal".into(),
        revision: 1,
        block_ping4: false,
        block_ping6: true,
        default_deny4: true,
        default_deny6: false,
        ssh_port: String::new(),
        omit_keep: String::new(),
        rules_json: "[]".into(),
        delivery_status: fwstore::DELIVERY_APPLIED.into(),
        delivery_error: String::new(),
        applied_revision: 1,
        snapshot_json: String::new(),
        snapshot_at: None,
        delivery_updated_at: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    env.state
        .db
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO client_firewall_intents (client, revision, block_ping4, block_ping6, default_deny4, default_deny6, rules_json)
                 VALUES ('c-heal', 1, 0, 1, 1, 0, '[]')",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let healed = fwstore::heal_paired_policy(&env.state.db, &mut row).expect("heal paired policy");
    assert!(healed);
    assert!(row.block_ping4 && row.block_ping6 && row.default_deny4 && row.default_deny6);
    let stored = fwstore::get(&env.state.db, "c-heal").unwrap().unwrap();
    assert!(stored.block_ping4 && stored.block_ping6 && stored.default_deny4 && stored.default_deny6);
}

// ============================================================================
// 2. End-to-end Firewall REST/RPC2 + Mock Agent + Delete ClearNode
// ============================================================================

#[tokio::test]
async fn s5_firewall_end_to_end_snapshot_save_adopt_install_and_clear() {
    let env = TestEnvS5::new().await;
    let app = env.router();
    let cookie = env.login_admin(&app).await;
    let (uuid, token) = env.create_s5_client("fw-node-1", true);

    // Public nodes payload must strip firewall & firewall_version
    let (pub_st, pub_val) = env
        .admin_json(&app, &cookie, Method::GET, "/api/nodes", None)
        .await;
    assert_eq!(pub_st, StatusCode::OK);
    let first_node = &pub_val["data"][0];
    assert!(first_node.get("firewall").is_none());
    assert!(first_node.get("firewall_version").is_none());

    // Initial GET firewall
    let (st, val) = env
        .admin_json(
            &app,
            &cookie,
            Method::GET,
            &format!("/api/admin/firewall/{uuid}"),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val["data"]["supported"], true);
    assert_eq!(val["data"]["online"], true);

    // Snapshot with mock agent reply (containing owned LITE_PLUS noise + ufw outer_manager)
    let st_bg = Arc::clone(&env.state);
    let app_bg = app.clone();
    let uuid_bg = uuid.clone();
    let tok_bg = token.clone();
    let responder = tokio::spawn(async move {
        let ev = poll_event_method(&st_bg, &uuid_bg, v2::METHOD_AGENT_FIREWALL_SNAPSHOT).await;
        let req_id = ev.params.unwrap()["request_id"].as_str().unwrap().to_string();
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/clients/v2/rpc")
            .header(header::AUTHORIZATION, format!("Bearer {tok_bg}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": v2::METHOD_AGENT_FIREWALL_RESULT,
                    "params": {
                        "request_id": req_id,
                        "kind": "snapshot",
                        "status": "ok",
                        "backend": "nft",
                        "privileged": true,
                        "supported": true,
                        "outer_managers": ["ufw"],
                        "ssh_port": "22",
                        "host_rules": [
                            {"key": "noise", "raw": "jump LITE_PLUS", "adoptable": false},
                            {"key": "host-8080", "adoptable": true, "action": "allow", "protocol": "tcp", "port": "8080", "stack": "v4", "comment": "legacy web"}
                        ]
                    }
                })
                .to_string(),
            ))
            .unwrap();
        let _ = send_req(&app_bg, req).await;
    });

    let (st, snap_val) = env
        .admin_json(
            &app,
            &cookie,
            Method::POST,
            &format!("/api/admin/firewall/{uuid}/snapshot"),
            None,
        )
        .await;
    responder.await.unwrap();
    assert_eq!(st, StatusCode::OK, "snapshot failed: {snap_val}");
    assert_eq!(snap_val["data"]["live"], true);
    let host_rules = snap_val["data"]["snapshot"]["host_rules"].as_array().unwrap();
    assert_eq!(host_rules.len(), 1);
    assert_eq!(host_rules[0]["key"], "host-8080");

    // Attempt enabling default_deny while ufw conflict exists -> rejected before consuming grant
    let page_id = "fw-page-1";
    let grant = env.issue_grant(&app, &cookie, page_id).await;
    let st_bg = Arc::clone(&env.state);
    let app_bg = app.clone();
    let uuid_bg = uuid.clone();
    let tok_bg = token.clone();
    let conflict_responder = tokio::spawn(async move {
        let ev = poll_event_method(&st_bg, &uuid_bg, v2::METHOD_AGENT_FIREWALL_SNAPSHOT).await;
        let req_id = ev.params.unwrap()["request_id"].as_str().unwrap().to_string();
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/clients/v2/rpc")
            .header(header::AUTHORIZATION, format!("Bearer {tok_bg}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": v2::METHOD_AGENT_FIREWALL_RESULT,
                    "params": {
                        "request_id": req_id,
                        "kind": "snapshot",
                        "status": "ok",
                        "backend": "nft",
                        "outer_managers": ["ufw"],
                        "supported": true
                    }
                })
                .to_string(),
            ))
            .unwrap();
        let _ = send_req(&app_bg, req).await;
    });
    let (st, err_val) = env
        .admin_json(
            &app,
            &cookie,
            Method::PUT,
            &format!("/api/admin/firewall/{uuid}"),
            Some(json!({
                "default_deny_v4": true,
                "grant": grant,
                "page_id": page_id,
                "rules": []
            })),
        )
        .await;
    conflict_responder.await.unwrap();
    assert_ne!(st, StatusCode::OK);
    assert!(err_val.to_string().contains("ufw or firewalld"), "{err_val}");

    // Save firewall rules using the SAME grant (proving conflict did not consume it)
    let st_bg = Arc::clone(&env.state);
    let app_bg = app.clone();
    let uuid_bg = uuid.clone();
    let tok_bg = token.clone();
    let apply_responder = tokio::spawn(async move {
        let ev = poll_event_method(&st_bg, &uuid_bg, v2::METHOD_AGENT_FIREWALL_APPLY).await;
        let p = ev.params.unwrap();
        let req_id = p["request_id"].as_str().unwrap().to_string();
        let rev = p["intent"]["revision"].as_u64().unwrap();
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/clients/v2/rpc")
            .header(header::AUTHORIZATION, format!("Bearer {tok_bg}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": v2::METHOD_AGENT_FIREWALL_RESULT,
                    "params": {
                        "request_id": req_id,
                        "kind": "apply",
                        "status": "ok",
                        "revision": rev,
                        "backend": "nft",
                        "supported": true,
                        "ssh_port": "2222",
                        "host_rules": [
                            {"key": "host-8080", "adoptable": true, "action": "allow", "protocol": "tcp", "port": "8080", "stack": "v4", "comment": "legacy web"}
                        ]
                    }
                })
                .to_string(),
            ))
            .unwrap();
        let _ = send_req(&app_bg, req).await;
    });
    let (st, save_val) = env
        .admin_json(
            &app,
            &cookie,
            Method::PUT,
            &format!("/api/admin/firewall/{uuid}"),
            Some(json!({
                "ssh_port": "2222",
                "block_ping_v4": true,
                "rules": [{
                    "enabled": true,
                    "action": "allow",
                    "protocol": "both",
                    "port": "443",
                    "stack": "v4",
                    "comment": "https"
                }],
                "grant": grant,
                "page_id": page_id
            })),
        )
        .await;
    apply_responder.await.unwrap();
    assert_eq!(st, StatusCode::OK, "save firewall failed: {save_val}");
    assert_eq!(save_val["data"]["delivery_status"], "applied");
    assert_eq!(save_val["data"]["applied_revision"], 1);
    assert_eq!(save_val["data"]["intent"]["block_ping_v6"], true);
    assert_eq!(save_val["data"]["intent"]["rules"].as_array().unwrap().len(), 2);
    let next_grant = save_val["data"]["next_grant"]
        .as_str()
        .expect("rotated grant")
        .to_string();

    // Failed apply with changed ssh_port reverts ssh_port back to "2222"
    let st_bg = Arc::clone(&env.state);
    let app_bg = app.clone();
    let uuid_bg = uuid.clone();
    let tok_bg = token.clone();
    let fail_responder = tokio::spawn(async move {
        let ev = poll_event_method(&st_bg, &uuid_bg, v2::METHOD_AGENT_FIREWALL_APPLY).await;
        let req_id = ev.params.unwrap()["request_id"].as_str().unwrap().to_string();
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/clients/v2/rpc")
            .header(header::AUTHORIZATION, format!("Bearer {tok_bg}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": v2::METHOD_AGENT_FIREWALL_RESULT,
                    "params": {
                        "request_id": req_id,
                        "kind": "apply",
                        "status": "rolled_back",
                        "error": "watchdog rolled back",
                        "backend": "nft",
                        "supported": true,
                        "ssh_port": "2222",
                        "host_rules": [
                            {"key": "host-8080", "adoptable": true, "action": "allow", "protocol": "tcp", "port": "8080", "stack": "v4", "comment": "legacy web"}
                        ]
                    }
                })
                .to_string(),
            ))
            .unwrap();
        let _ = send_req(&app_bg, req).await;
    });
    let (st, fail_val) = env
        .admin_json(
            &app,
            &cookie,
            Method::PUT,
            &format!("/api/admin/firewall/{uuid}"),
            Some(json!({
                "ssh_port": "2299",
                "rules": [],
                "grant": next_grant,
                "page_id": page_id
            })),
        )
        .await;
    fail_responder.await.unwrap();
    assert_eq!(st, StatusCode::OK);
    assert_eq!(fail_val["data"]["delivery_status"], "failed");
    assert_eq!(fail_val["data"]["intent"]["ssh_port"], "2222");
    let next_grant = fail_val["data"]["next_grant"].as_str().unwrap().to_string();

    // Adopt host rule with disable_original=true
    let st_bg = Arc::clone(&env.state);
    let app_bg = app.clone();
    let uuid_bg = uuid.clone();
    let tok_bg = token.clone();
    let adopt_responder = tokio::spawn(async move {
        let ev1 = poll_event_method(&st_bg, &uuid_bg, v2::METHOD_AGENT_FIREWALL_APPLY).await;
        let p1 = ev1.params.unwrap();
        let req_id1 = p1["request_id"].as_str().unwrap().to_string();
        let rev1 = p1["intent"]["revision"].as_u64().unwrap();
        let r1 = Request::builder()
            .method(Method::POST)
            .uri("/api/clients/v2/rpc")
            .header(header::AUTHORIZATION, format!("Bearer {tok_bg}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "jsonrpc": "2.0", "id": 6,
                    "method": v2::METHOD_AGENT_FIREWALL_RESULT,
                    "params": {"request_id": req_id1, "kind": "apply", "status": "ok", "revision": rev1, "backend": "nft", "supported": true}
                })
                .to_string(),
            ))
            .unwrap();
        let _ = send_req(&app_bg, r1).await;

        let ev2 = poll_event_method(&st_bg, &uuid_bg, v2::METHOD_AGENT_FIREWALL_ADOPT).await;
        let req_id2 = ev2.params.unwrap()["request_id"].as_str().unwrap().to_string();
        let r2 = Request::builder()
            .method(Method::POST)
            .uri("/api/clients/v2/rpc")
            .header(header::AUTHORIZATION, format!("Bearer {tok_bg}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "jsonrpc": "2.0", "id": 7,
                    "method": v2::METHOD_AGENT_FIREWALL_RESULT,
                    "params": {"request_id": req_id2, "kind": "adopt", "status": "ok", "backend": "nft", "supported": true}
                })
                .to_string(),
            ))
            .unwrap();
        let _ = send_req(&app_bg, r2).await;
    });
    let (st, adopt_val) = env
        .admin_json(
            &app,
            &cookie,
            Method::POST,
            &format!("/api/admin/firewall/{uuid}/adopt"),
            Some(json!({
                "keys": ["host-8080"],
                "disable_original": true,
                "grant": next_grant,
                "page_id": page_id
            })),
        )
        .await;
    adopt_responder.await.unwrap();
    assert_eq!(st, StatusCode::OK, "adopt failed: {adopt_val}");
    let rules = adopt_val["data"]["intent"]["rules"].as_array().unwrap();
    assert!(rules.iter().any(|r| r["port"] == "8080" && r["origin"] == "imported"));
    let next_grant = adopt_val["data"]["next_grant"].as_str().unwrap().to_string();

    // Install nftables
    let st_bg = Arc::clone(&env.state);
    let app_bg = app.clone();
    let uuid_bg = uuid.clone();
    let tok_bg = token.clone();
    let install_responder = tokio::spawn(async move {
        let ev = poll_event_method(&st_bg, &uuid_bg, v2::METHOD_AGENT_FIREWALL_INSTALL).await;
        let req_id = ev.params.unwrap()["request_id"].as_str().unwrap().to_string();
        let r = Request::builder()
            .method(Method::POST)
            .uri("/api/clients/v2/rpc")
            .header(header::AUTHORIZATION, format!("Bearer {tok_bg}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "jsonrpc": "2.0", "id": 8,
                    "method": v2::METHOD_AGENT_FIREWALL_RESULT,
                    "params": {"request_id": req_id, "kind": "install", "status": "ok", "backend": "nft", "supported": true}
                })
                .to_string(),
            ))
            .unwrap();
        let _ = send_req(&app_bg, r).await;
    });
    let (st, inst_val) = env
        .admin_json(
            &app,
            &cookie,
            Method::POST,
            &format!("/api/admin/firewall/{uuid}/install"),
            Some(json!({"grant": next_grant, "page_id": page_id})),
        )
        .await;
    install_responder.await.unwrap();
    assert_eq!(st, StatusCode::OK, "install failed: {inst_val}");
    assert_eq!(inst_val["data"]["live"], true);

    // Removing the client must clean client_firewall_intents
    let (st, _) = env
        .admin_json(
            &app,
            &cookie,
            Method::POST,
            &format!("/api/admin/client/{uuid}/remove"),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(fwstore::get(&env.state.db, &uuid).unwrap().is_none());
}

// ============================================================================
// 3. Protection validation & SQLite store transactions / pruning
// ============================================================================

#[tokio::test]
async fn s5_protection_validation_and_store_transactions() {
    // Reject relative/Windows paths, nginx_combined without bind, proxy+enforce, duplicate sshd
    assert!(protection::normalize_config(v2::ProtectionConfig {
        sources: vec![v2::ProtectionLogSource {
            id: "s1".into(),
            format: v2::PROTECTION_LOG_CADDY_JSON.into(),
            path: "access.log".into(),
            ..Default::default()
        }],
        ..Default::default()
    })
    .is_err());

    assert!(protection::normalize_config(v2::ProtectionConfig {
        sources: vec![v2::ProtectionLogSource {
            id: "s1".into(),
            format: v2::PROTECTION_LOG_CADDY_JSON.into(),
            path: r"C:\logs\access.log".into(),
            ..Default::default()
        }],
        ..Default::default()
    })
    .is_err());

    assert!(protection::normalize_config(v2::ProtectionConfig {
        sources: vec![v2::ProtectionLogSource {
            id: "s1".into(),
            format: v2::PROTECTION_LOG_NGINX_COMBINED.into(),
            path: "/var/log/nginx/access.log".into(),
            ..Default::default()
        }],
        ..Default::default()
    })
    .is_err());

    assert!(protection::normalize_config(v2::ProtectionConfig {
        sources: vec![v2::ProtectionLogSource {
            id: "s1".into(),
            format: v2::PROTECTION_LOG_CADDY_JSON.into(),
            path: "/var/log/caddy/access.log".into(),
            deploy_mode: v2::PROTECTION_DEPLOY_PROXY.into(),
            ..Default::default()
        }],
        policies: vec![v2::ProtectionPolicy {
            id: "p1".into(),
            port: "443".into(),
            mode: v2::PROTECTION_MODE_ENFORCE.into(),
            source_id: "s1".into(),
            ..Default::default()
        }],
        ..Default::default()
    })
    .is_err());

    assert!(protection::normalize_config(v2::ProtectionConfig {
        sources: vec![
            v2::ProtectionLogSource {
                id: "s1".into(),
                format: v2::PROTECTION_LOG_SSHD.into(),
                path: v2::PROTECTION_JOURNAL_SSHD.into(),
                bind_port: "22".into(),
                ..Default::default()
            },
            v2::ProtectionLogSource {
                id: "s2".into(),
                format: v2::PROTECTION_LOG_SSHD.into(),
                path: "/var/log/auth.log".into(),
                bind_port: "22".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    })
    .is_err());

    // Valid sshd journal source strips path rules & normalizes permanent ban
    let cfg = protection::normalize_config(v2::ProtectionConfig {
        whitelist: vec!["203.0.113.1".into(), "203.0.113.1".into()],
        sources: vec![v2::ProtectionLogSource {
            id: "s1".into(),
            format: v2::PROTECTION_LOG_SSHD.into(),
            path: v2::PROTECTION_JOURNAL_SSHD.into(),
            bind_port: "2222".into(),
            ..Default::default()
        }],
        policies: vec![v2::ProtectionPolicy {
            id: "p1".into(),
            port: "2222".into(),
            source_id: "s1".into(),
            mode: v2::PROTECTION_MODE_ENFORCE.into(),
            ban_duration_sec: -30,
            request_window_sec: 60,
            request_threshold: 3,
            paths: vec!["/admin".into()],
            path_threshold: 5,
            path_window_sec: 60,
            ..Default::default()
        }],
        ..Default::default()
    })
    .expect("valid sshd config");
    assert_eq!(cfg.whitelist, vec!["203.0.113.1"]);
    assert_eq!(cfg.policies[0].ban_duration_sec, v2::PROTECTION_BAN_PERMANENT_SEC);
    assert!(cfg.policies[0].paths.is_empty());
    assert_eq!(cfg.policies[0].path_threshold, 0);

    // 7-day activity retention semantics
    let now = Utc.with_ymd_and_hms(2026, 11, 18, 8, 0, 0).unwrap();
    let cutoff = now - ChronoDuration::days(7);
    assert!(!protstore::protection_activity_stale(
        v2::PROTECTION_BAN_ACTIVE,
        Some(now - ChronoDuration::minutes(1)),
        Some(now + ChronoDuration::minutes(10)),
        now
    ));
    assert!(!protstore::protection_activity_stale(
        v2::PROTECTION_BAN_ACTIVE,
        Some(cutoff - ChronoDuration::days(1)),
        Some(v2::protection_ban_never_at()),
        now
    ));
    assert!(protstore::protection_activity_stale(
        v2::PROTECTION_BAN_ACTIVE,
        Some(cutoff - ChronoDuration::hours(1)),
        Some(cutoff - ChronoDuration::minutes(1)),
        now
    ));
    assert!(protstore::protection_activity_stale(
        v2::PROTECTION_BAN_REVOKED,
        Some(cutoff - ChronoDuration::hours(1)),
        Some(v2::protection_ban_never_at()),
        now
    ));

    // DeleteGroup & PruneExpiredActivity in SQLite
    let env = TestEnvS5::new().await;
    let db = &env.state.db;
    let gid = "grp-test-1";
    let node = "node-test-1";
    let mut g = ProtectionGroup {
        id: gid.into(),
        name: "Shared Group".into(),
        enabled: true,
        revision: 3,
        created_at: now,
        updated_at: now,
    };
    protstore::save_group(db, &mut g).unwrap();
    protstore::replace_members(db, gid, &[node.into()]).unwrap();
    protstore::record_leave(db, gid, node, 3).unwrap();
    protstore::revoke_group_ip(db, gid, "198.51.100.1", now).unwrap();
    protstore::save_config(
        db,
        node,
        &v2::ProtectionConfig {
            enabled: true,
            policies: vec![
                v2::ProtectionPolicy {
                    id: "p1".into(),
                    port: "22".into(),
                    group_id: gid.into(),
                    ..Default::default()
                },
                v2::ProtectionPolicy {
                    id: "p2".into(),
                    port: "443".into(),
                    group_id: String::new(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
    )
    .unwrap();

    // Stale >30d revoke & finished upgrade op should be pruned; fresh/active preserved
    let stale_at = now - ChronoDuration::days(31);
    let fresh_at = now - ChronoDuration::days(5);
    let mut g2 = ProtectionGroup {
        id: "grp-keep".into(),
        name: "Keep".into(),
        enabled: true,
        revision: 1,
        created_at: now,
        updated_at: now,
    };
    protstore::save_group(db, &mut g2).unwrap();
    protstore::revoke_group_ip(db, "grp-keep", "203.0.113.1", stale_at).unwrap();
    protstore::revoke_group_ip(db, "grp-keep", "203.0.113.2", fresh_at).unwrap();
    protstore::save_upgrade_op(
        db,
        &ProtectionUpgradeOp {
            id: "op-stale".into(),
            client: node.into(),
            phase: "ready".into(),
            started_at: stale_at,
            finished_at: Some(stale_at),
            result: "ok".into(),
            error: String::new(),
            request_id: String::new(),
        },
    )
    .unwrap();
    protstore::save_upgrade_op(
        db,
        &ProtectionUpgradeOp {
            id: "op-active".into(),
            client: node.into(),
            phase: "install".into(),
            started_at: stale_at,
            finished_at: None,
            result: String::new(),
            error: String::new(),
            request_id: String::new(),
        },
    )
    .unwrap();

    protstore::prune_expired_activity(db, now).unwrap();
    let revokes = protstore::list_revokes(db, "grp-keep").unwrap();
    assert!(!revokes.contains_key("203.0.113.1"));
    assert!(revokes.contains_key("203.0.113.2"));
    assert!(protstore::active_upgrade_op(db, node).unwrap().is_some());

    // DeleteGroup cascades & strips GroupID from node policies + bumps revision
    protstore::delete_group(db, gid).unwrap();
    assert!(protstore::get_group(db, gid).unwrap().is_none());
    assert!(protstore::list_members(db, gid).unwrap().is_empty());
    assert!(protstore::list_pending_leaves(db, node).unwrap().is_empty());
    let cfg_row = protstore::get_config(db, node).unwrap().unwrap();
    assert_eq!(cfg_row.revision, 2);
    let parsed = protstore::config_from_row(Some(&cfg_row));
    assert_eq!(parsed.policies[0].group_id, "");
}

// ============================================================================
// 4. End-to-end Protection precheck, upgrade, config, preview, and groups
// ============================================================================

#[tokio::test]
async fn s5_protection_end_to_end_precheck_upgrade_config_preview_and_groups() {
    let env = TestEnvS5::new().await;
    let app = env.router();
    let cookie = env.login_admin(&app).await;
    let (uuid_a, tok_a) = env.create_s5_client("prot-a", true);
    let (uuid_b, _tok_b) = env.create_s5_client("prot-b", true);

    // Precheck node A (mock agent returns runtime_ready=true)
    let st_bg = Arc::clone(&env.state);
    let app_bg = app.clone();
    let uuid_bg = uuid_a.clone();
    let tok_bg = tok_a.clone();
    let precheck_resp = tokio::spawn(async move {
        let ev = poll_event_method(&st_bg, &uuid_bg, v2::METHOD_AGENT_PROTECTION_PRECHECK).await;
        let req_id = ev.params.unwrap()["request_id"].as_str().unwrap().to_string();
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/clients/v2/rpc")
            .header(header::AUTHORIZATION, format!("Bearer {tok_bg}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "jsonrpc": "2.0", "id": 10,
                    "method": v2::METHOD_AGENT_PROTECTION_RESULT,
                    "params": {
                        "request_id": req_id,
                        "kind": "precheck",
                        "status": "ok",
                        "capability": {
                            "platform": "linux",
                            "linux": true,
                            "privileged": true,
                            "nft_present": true,
                            "nft_version": "1.0.9",
                            "runtime_ready": true,
                            "runtime_enabled": true
                        }
                    }
                })
                .to_string(),
            ))
            .unwrap();
        let _ = send_req(&app_bg, req).await;
    });
    let (st, pre_val) = env
        .admin_json(
            &app,
            &cookie,
            Method::POST,
            &format!("/api/admin/protection/{uuid_a}/precheck"),
            None,
        )
        .await;
    precheck_resp.await.unwrap();
    assert_eq!(st, StatusCode::OK, "precheck failed: {pre_val}");
    assert_eq!(pre_val["data"]["capability"]["runtime_ready"], true);

    // Also mark node B ready via capability save
    protstore::save_capability(
        &env.state.db,
        &uuid_b,
        &v2::ProtectionCapability {
            platform: "linux".into(),
            linux: true,
            privileged: true,
            nft_present: true,
            runtime_ready: true,
            runtime_enabled: true,
            ..Default::default()
        },
    )
    .unwrap();

    // Upgrade node A
    let page_id = "prot-page-1";
    let grant = env.issue_grant(&app, &cookie, page_id).await;
    let st_bg = Arc::clone(&env.state);
    let app_bg = app.clone();
    let uuid_bg = uuid_a.clone();
    let tok_bg = tok_a.clone();
    let upg_resp = tokio::spawn(async move {
        let ev = poll_event_method(&st_bg, &uuid_bg, v2::METHOD_AGENT_PROTECTION_UPGRADE).await;
        let p = ev.params.unwrap();
        let req_id = p["request_id"].as_str().unwrap().to_string();
        let op_id = p["op_id"].as_str().unwrap().to_string();
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/clients/v2/rpc")
            .header(header::AUTHORIZATION, format!("Bearer {tok_bg}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "jsonrpc": "2.0", "id": 11,
                    "method": v2::METHOD_AGENT_PROTECTION_RESULT,
                    "params": {
                        "request_id": req_id,
                        "kind": "upgrade",
                        "status": "ok",
                        "op_id": op_id,
                        "phase": "ready",
                        "runtime_enabled": true
                    }
                })
                .to_string(),
            ))
            .unwrap();
        let _ = send_req(&app_bg, req).await;
    });
    let (st, upg_val) = env
        .admin_json(
            &app,
            &cookie,
            Method::POST,
            &format!("/api/admin/protection/{uuid_a}/upgrade"),
            Some(json!({"grant": grant, "page_id": page_id})),
        )
        .await;
    upg_resp.await.unwrap();
    assert_eq!(st, StatusCode::OK, "upgrade failed: {upg_val}");
    assert_eq!(upg_val["data"]["upgrade"]["phase"], "ready");
    assert!(upg_val["data"]["upgrade"]["finished_at"].is_string());
    let grant = upg_val["data"]["next_grant"].as_str().unwrap().to_string();

    // Create protection group with A and B
    let (st, grp_val) = env
        .admin_json(
            &app,
            &cookie,
            Method::POST,
            "/api/admin/protection-groups",
            Some(json!({
                "uuid": uuid_a,
                "name": "Edge-Group",
                "members": [uuid_a, uuid_b],
                "grant": grant,
                "page_id": page_id
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "create group failed: {grp_val}");
    let group_id = grp_val["data"]["groups"][0]["id"]
        .as_str()
        .expect("group id")
        .to_string();
    assert_eq!(
        grp_val["data"]["groups"][0]["members"].as_array().unwrap().len(),
        2
    );
    let grant = grp_val["data"]["next_grant"].as_str().unwrap().to_string();

    // Save config on node A linked to group
    let (st, cfg_val) = env
        .admin_json(
            &app,
            &cookie,
            Method::PUT,
            &format!("/api/admin/protection/{uuid_a}"),
            Some(json!({
                "grant": grant,
                "page_id": page_id,
                "config": {
                    "enabled": true,
                    "runtime_enabled": true,
                    "sources": [{
                        "id": "src-web",
                        "format": "caddy_json",
                        "path": "/var/log/caddy/access.log"
                    }],
                    "policies": [{
                        "id": "pol-web",
                        "name": "web scan",
                        "enabled": true,
                        "mode": "enforce",
                        "protocol": "tcp",
                        "port": "443",
                        "ban_duration_sec": 600,
                        "group_id": group_id,
                        "path_window_sec": 60,
                        "path_threshold": 3,
                        "paths": ["/wp-login.php"],
                        "source_id": "src-web"
                    }]
                }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "save protection failed: {cfg_val}");
    assert_eq!(cfg_val["data"]["delivery_status"], "sent");
    let grant = cfg_val["data"]["next_grant"].as_str().unwrap().to_string();

    // Agent consumes applyConfig and replies ok with source_stats
    let ev = poll_event_method(&env.state, &uuid_a, v2::METHOD_AGENT_PROTECTION_APPLY_CONFIG).await;
    let req_id = ev.params.unwrap()["request_id"].as_str().unwrap().to_string();
    env.agent_rpc(
        &app,
        &tok_a,
        v2::METHOD_AGENT_PROTECTION_RESULT,
        json!({
            "request_id": req_id,
            "kind": "apply_config",
            "status": "ok",
            "revision": 1,
            "source_stats": [{"id": "src-web", "parsed": 42, "dropped": 0, "errors": 0, "queue_dropped": 0}]
        }),
    )
    .await;

    // Preview access log
    let st_bg = Arc::clone(&env.state);
    let app_bg = app.clone();
    let uuid_bg = uuid_a.clone();
    let tok_bg = tok_a.clone();
    let preview_resp = tokio::spawn(async move {
        let ev = poll_event_method(&st_bg, &uuid_bg, v2::METHOD_AGENT_PROTECTION_PREVIEW).await;
        let req_id = ev.params.unwrap()["request_id"].as_str().unwrap().to_string();
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/clients/v2/rpc")
            .header(header::AUTHORIZATION, format!("Bearer {tok_bg}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "jsonrpc": "2.0", "id": 12,
                    "method": v2::METHOD_AGENT_PROTECTION_RESULT,
                    "params": {
                        "request_id": req_id,
                        "kind": "preview",
                        "status": "ok",
                        "preview": [{"ip": "203.0.113.5", "method": "GET", "path": "/wp-login.php", "status": 404}]
                    }
                })
                .to_string(),
            ))
            .unwrap();
        let _ = send_req(&app_bg, req).await;
    });
    let (st, pv_val) = env
        .admin_json(
            &app,
            &cookie,
            Method::POST,
            &format!("/api/admin/protection/{uuid_a}/preview"),
            Some(json!({
                "grant": grant,
                "page_id": page_id,
                "source_id": "src-web",
                "path": "/var/log/caddy/access.log",
                "format": "caddy_json"
            })),
        )
        .await;
    preview_resp.await.unwrap();
    assert_eq!(st, StatusCode::OK, "preview failed: {pv_val}");
    assert_eq!(pv_val["data"]["preview"][0]["ip"], "203.0.113.5");
    assert_eq!(pv_val["data"]["delivery_status"], "applied");
    assert_eq!(pv_val["data"]["source_stats"][0]["parsed"], 42);
    let grant = pv_val["data"]["next_grant"].as_str().unwrap().to_string();

    // Update group removing node B -> records leave tombstone & dispatches empty snapshot to B
    let (st, upd_val) = env
        .admin_json(
            &app,
            &cookie,
            Method::POST,
            "/api/admin/protection-groups",
            Some(json!({
                "id": group_id,
                "name": "Edge-Group-Renamed",
                "enabled": true,
                "members": [uuid_a],
                "grant": grant,
                "page_id": page_id
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "update group failed: {upd_val}");
    assert_eq!(
        protstore::list_pending_leaves(&env.state.db, &uuid_b)
            .unwrap()
            .len(),
        1
    );
    let leave_ev = poll_event_method(
        &env.state,
        &uuid_b,
        v2::METHOD_AGENT_PROTECTION_GROUP_SNAPSHOT,
    )
    .await;
    let leave_req_id = leave_ev.params.unwrap()["request_id"]
        .as_str()
        .unwrap()
        .to_string();
    // Node B acks empty snapshot -> tombstone cleared
    env.state.protection.complete_result(
        &uuid_b,
        v2::ProtectionResultParams {
            request_id: leave_req_id,
            kind: v2::PROTECTION_KIND_GROUP_SNAPSHOT.into(),
            status: v2::PROTECTION_STATUS_OK.into(),
            group_id: group_id.clone(),
            group_revision: 2,
            ..Default::default()
        },
    );
    assert!(protstore::list_pending_leaves(&env.state.db, &uuid_b)
        .unwrap()
        .is_empty());

    // Delete group
    let grant = upd_val["data"]["next_grant"].as_str().unwrap().to_string();
    let (st, _) = env
        .admin_json(
            &app,
            &cookie,
            Method::DELETE,
            &format!("/api/admin/protection-groups/{group_id}"),
            Some(json!({"grant": grant, "page_id": page_id})),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, list_val) = env
        .admin_json(&app, &cookie, Method::GET, "/api/admin/protection-groups", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(list_val["data"]["groups"].as_array().unwrap().is_empty());
}

// ============================================================================
// 5. Protection report ingest, shared fanout, unban & whitelist revocation
// ============================================================================

#[tokio::test]
async fn s5_protection_report_fanout_unban_and_whitelist() {
    let env = TestEnvS5::new().await;
    let app = env.router();
    let cookie = env.login_admin(&app).await;
    let (uuid_a, tok_a) = env.create_s5_client("fan-a", true);
    let (uuid_b, _tok_b) = env.create_s5_client("fan-b", true);

    for u in [&uuid_a, &uuid_b] {
        protstore::save_capability(
            &env.state.db,
            u,
            &v2::ProtectionCapability {
                platform: "linux".into(),
                linux: true,
                privileged: true,
                nft_present: true,
                runtime_ready: true,
                runtime_enabled: true,
                ..Default::default()
            },
        )
        .unwrap();
    }

    let group = env
        .state
        .protection
        .create_group("Shared-Fanout", &[uuid_a.clone(), uuid_b.clone()])
        .expect("create group");

    let cfg = v2::ProtectionConfig {
        enabled: true,
        runtime_enabled: true,
        sources: vec![v2::ProtectionLogSource {
            id: "s1".into(),
            format: v2::PROTECTION_LOG_CADDY_JSON.into(),
            path: "/var/log/caddy/access.log".into(),
            ..Default::default()
        }],
        policies: vec![v2::ProtectionPolicy {
            id: "p-shared".into(),
            enabled: true,
            mode: v2::PROTECTION_MODE_ENFORCE.into(),
            protocol: "tcp".into(),
            port: "443".into(),
            ban_duration_sec: 600,
            group_id: group.id.clone(),
            source_id: "s1".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    env.state.protection.save_config(&uuid_a, cfg.clone()).unwrap();
    // Drain applyConfig queued on A
    let _ = env.state.agent_hub.take_v2_events(&uuid_a, &[], 0);

    // Node A reports a ban execution -> fans out to Node B
    let now = Utc::now();
    let created = (now - ChronoDuration::seconds(1)).to_rfc3339();
    let expires = (now + ChronoDuration::seconds(600)).to_rfc3339();
    env.agent_rpc(
        &app,
        &tok_a,
        v2::METHOD_AGENT_PROTECTION_REPORT,
        json!({
            "config_revision": 1,
            "executions": [{
                "ban_id": "ban-1",
                "event_id": "evt-1",
                "ip": "198.51.100.77",
                "policy_id": "p-shared",
                "reason_type": "path_scan",
                "created_at": created,
                "expires_at": expires,
                "group_id": group.id
            }]
        }),
    )
    .await;

    // Node B must receive agent.protection.ban with reason_type=shared and observed_revision=2
    let ban_ev = poll_event_method(&env.state, &uuid_b, v2::METHOD_AGENT_PROTECTION_BAN).await;
    let bp = ban_ev.params.unwrap();
    assert_eq!(bp["reason"]["ip"], "198.51.100.77");
    assert_eq!(bp["reason"]["reason_type"], v2::PROTECTION_REASON_SHARED);
    assert_eq!(bp["reason"]["source_node"], uuid_a);
    assert_eq!(bp["observed_revision"], 2);

    // Duplicate event_id must NOT fan out again
    env.agent_rpc(
        &app,
        &tok_a,
        v2::METHOD_AGENT_PROTECTION_REPORT,
        json!({
            "config_revision": 1,
            "executions": [{
                "ban_id": "ban-1",
                "event_id": "evt-1",
                "ip": "198.51.100.77",
                "policy_id": "p-shared",
                "reason_type": "path_scan",
                "created_at": created,
                "expires_at": expires,
                "group_id": group.id
            }]
        }),
    )
    .await;
    assert!(env
        .state
        .agent_hub
        .take_v2_events(&uuid_b, &[], 0)
        .is_empty());

    // Local unban on grouped IP must be rejected
    let page_id = "unban-page";
    let grant = env.issue_grant(&app, &cookie, page_id).await;
    let (st, err_val) = env
        .admin_json(
            &app,
            &cookie,
            Method::POST,
            &format!("/api/admin/protection/{uuid_b}/unban"),
            Some(json!({
                "ip": "198.51.100.77",
                "grant": grant,
                "page_id": page_id
            })),
        )
        .await;
    assert_ne!(st, StatusCode::OK);
    assert!(err_val.to_string().contains("联动组"), "{err_val}");

    // Group unban succeeds, marks source node A local=true and peer B local=false
    let grant2 = env.issue_grant(&app, &cookie, page_id).await;
    let (st, unban_val) = env
        .admin_json(
            &app,
            &cookie,
            Method::POST,
            &format!("/api/admin/protection/{uuid_b}/unban"),
            Some(json!({
                "ip": "198.51.100.77",
                "group_id": group.id,
                "grant": grant2,
                "page_id": page_id
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "group unban failed: {unban_val}");
    let unban_a = poll_event_method(&env.state, &uuid_a, v2::METHOD_AGENT_PROTECTION_UNBAN).await;
    let unban_b = poll_event_method(&env.state, &uuid_b, v2::METHOD_AGENT_PROTECTION_UNBAN).await;
    assert_eq!(unban_a.params.as_ref().unwrap()["local"], true);
    assert!(
        unban_b.params.as_ref().unwrap().get("local").is_none()
            || unban_b.params.as_ref().unwrap()["local"] == false
    );

    // Delayed old hit formed BEFORE reset_at must be stored revoked and NOT fanned out
    let old_created = (Utc::now() - ChronoDuration::minutes(5)).to_rfc3339();
    env.agent_rpc(
        &app,
        &tok_a,
        v2::METHOD_AGENT_PROTECTION_REPORT,
        json!({
            "config_revision": 1,
            "executions": [{
                "ban_id": "ban-old",
                "event_id": "evt-old",
                "ip": "198.51.100.77",
                "policy_id": "p-shared",
                "reason_type": "path_scan",
                "created_at": old_created,
                "expires_at": (Utc::now() + ChronoDuration::seconds(600)).to_rfc3339(),
                "group_id": group.id
            }]
        }),
    )
    .await;
    let old_ban = protstore::get_ban_by_event(&env.state.db, "evt-old")
        .unwrap()
        .unwrap();
    assert_eq!(old_ban.status, v2::PROTECTION_BAN_REVOKED);
    assert!(env
        .state
        .agent_hub
        .take_v2_events(&uuid_b, &[], 0)
        .is_empty());

    // New attack formed AFTER reset_at MUST fan out again
    let fresh_created = (Utc::now() + ChronoDuration::seconds(2)).to_rfc3339();
    env.agent_rpc(
        &app,
        &tok_a,
        v2::METHOD_AGENT_PROTECTION_REPORT,
        json!({
            "config_revision": 1,
            "executions": [{
                "ban_id": "ban-fresh",
                "event_id": "evt-fresh",
                "ip": "198.51.100.77",
                "policy_id": "p-shared",
                "reason_type": "path_scan",
                "created_at": fresh_created,
                "expires_at": (Utc::now() + ChronoDuration::seconds(600)).to_rfc3339(),
                "group_id": group.id
            }]
        }),
    )
    .await;
    let ban_ev2 = poll_event_method(&env.state, &uuid_b, v2::METHOD_AGENT_PROTECTION_BAN).await;
    assert_eq!(ban_ev2.params.unwrap()["reason"]["event_id"], "evt-fresh");

    // Adding IP to node A whitelist revokes ban & dispatches unban to peer B
    let mut wl_cfg = cfg;
    wl_cfg.whitelist = vec!["198.51.100.77".into()];
    env.state.protection.save_config(&uuid_a, wl_cfg).unwrap();
    let wl_unban_b = poll_event_method(&env.state, &uuid_b, v2::METHOD_AGENT_PROTECTION_UNBAN).await;
    assert_eq!(wl_unban_b.params.unwrap()["ip"], "198.51.100.77");
}

// ============================================================================
// 6. Event queue coalescing by group_id & agent.pull push_pending delivery
// ============================================================================

#[tokio::test]
async fn s5_agent_coalesce_group_snapshot_and_pull_push_pending() {
    let env = TestEnvS5::new().await;
    let app = env.router();
    let (uuid, token) = env.create_s5_client("pull-node", false);

    // Enqueue 2 snapshots for group "g1" and 1 for "g2": g1 must coalesce to rev 2 while g2 stays
    env.state
        .protection
        .dispatch_group_snapshot(
            &uuid,
            v2::ProtectionGroupSnapshot {
                group: "g1".into(),
                revision: 1,
                bans: Vec::new(),
                revoked: HashMap::new(),
            },
        )
        .unwrap();
    env.state
        .protection
        .dispatch_group_snapshot(
            &uuid,
            v2::ProtectionGroupSnapshot {
                group: "g2".into(),
                revision: 1,
                bans: Vec::new(),
                revoked: HashMap::new(),
            },
        )
        .unwrap();
    env.state
        .protection
        .dispatch_group_snapshot(
            &uuid,
            v2::ProtectionGroupSnapshot {
                group: "g1".into(),
                revision: 2,
                bans: Vec::new(),
                revoked: HashMap::new(),
            },
        )
        .unwrap();

    let queued = env.state.agent_hub.take_v2_events(&uuid, &[], 0);
    let mut revs: HashMap<String, u64> = HashMap::new();
    let mut ids = Vec::new();
    for ev in queued {
        ids.push(ev.id);
        let snap = &ev.params.unwrap()["snapshot"];
        revs.insert(
            snap["group_id"].as_str().unwrap().to_string(),
            snap["revision"].as_u64().unwrap(),
        );
    }
    env.state.agent_hub.ack_v2_events(&uuid, &ids);
    assert_eq!(revs.len(), 2);
    assert_eq!(revs.get("g1"), Some(&2));
    assert_eq!(revs.get("g2"), Some(&1));

    // Save pending firewall intent while node is offline, then call agent.pull
    fwstore::save_intent(
        &env.state.db,
        &uuid,
        v2::FirewallIntent {
            block_ping4: true,
            rules: Vec::new(),
            ..Default::default()
        },
    )
    .unwrap();
    let pull_resp = env
        .agent_rpc(
            &app,
            &token,
            v2::METHOD_AGENT_PULL,
            json!({
                "capabilities": [v2::CAPABILITY_FIREWALL, v2::CAPABILITY_SERVICE_PROTECTION],
                "capability_versions": {
                    "firewall": v2::FIREWALL_VERSION,
                    "service_protection": v2::SERVICE_PROTECTION_VERSION
                }
            }),
        )
        .await;
    let events = pull_resp["result"]["events"].as_array().unwrap();
    let methods: HashSet<&str> = events
        .iter()
        .filter_map(|e| e["method"].as_str())
        .collect();
    assert!(
        methods.contains(v2::METHOD_AGENT_FIREWALL_APPLY),
        "expected pending firewall apply in pull response, got: {events:?}"
    );

    // Silence unused imports when compiling helper types
    let _ = (
        std::mem::size_of::<ProtectionBan>(),
        std::mem::size_of::<ProtectionGroupLeave>(),
        std::mem::size_of::<ProtectionGroupMember>(),
    );
}

// ============================================================================
// 7. Regression: removeClient delivers firewall clear frame before WS close
// ============================================================================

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
        let mut h = Sha1::new();
        h.update(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes());
        let expected = STANDARD.encode(h.finalize());
        assert!(
            header_text.contains(&expected),
            "missing accept key {expected} in {header_text}"
        );
        Self { stream }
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
async fn s5_remove_online_ws_client_delivers_firewall_clear_before_close() {
    let env = TestEnvS5::new().await;
    let app_serve = env.router();
    let app = env.router();
    let cookie = env.login_admin(&app).await;
    let (uuid, token) = env.create_s5_client("fw-ws-remove-node", false);

    let saved = fwstore::save_intent(
        &env.state.db,
        &uuid,
        v2::FirewallIntent {
            block_ping4: true,
            block_ping6: true,
            default_deny4: true,
            default_deny6: true,
            ssh_port: "22".into(),
            rules: vec![v2::FirewallRule {
                id: "allow-https".into(),
                enabled: true,
                action: "allow".into(),
                protocol: "tcp".into(),
                port: "443".into(),
                stack: "v4".into(),
                origin: v2::FIREWALL_ORIGIN_WEB.into(),
                priority: 100,
                ..Default::default()
            }],
            ..Default::default()
        },
    )
    .expect("save firewall intent");
    assert_eq!(saved.revision, 1);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap().to_string();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app_serve.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });

    // Agent WS must connect without an Origin header.
    let auth_hdr = format!("Bearer {token}");
    let mut agent_ws =
        MiniWs::connect(&addr, "/api/clients/v2/rpc", &[("Authorization", &auth_hdr)]).await;

    // Drain initial sync_on_connect frame so WS registration & writer task are ready.
    let (op0, raw0) = tokio::time::timeout(Duration::from_secs(3), agent_ws.recv_frame())
        .await
        .expect("timeout waiting initial sync_on_connect")
        .expect("expected initial sync_on_connect frame");
    assert_eq!(op0, 1, "expected text frame for sync_on_connect");
    let init_msg: Value = serde_json::from_slice(&raw0).expect("valid json");
    assert_eq!(init_msg["method"], v2::METHOD_AGENT_FIREWALL_APPLY);
    assert_eq!(init_msg["params"]["intent"]["revision"], saved.revision);
    assert_eq!(
        init_msg["params"]["intent"]["rules"].as_array().unwrap().len(),
        1
    );

    // Delete the online client via admin API.
    let (st, rm_val) = env
        .admin_json(
            &app,
            &cookie,
            Method::POST,
            &format!("/api/admin/client/{uuid}/remove"),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK, "remove client failed: {rm_val}");

    // Online WS agent must receive the empty firewall clear frame BEFORE the Close frame.
    let (op1, raw1) = tokio::time::timeout(Duration::from_secs(3), agent_ws.recv_frame())
        .await
        .expect("timeout waiting firewall clear frame")
        .expect("expected firewall clear frame before close");
    assert_eq!(
        op1, 1,
        "expected text frame with firewall clear before WS close, got opcode {op1}"
    );
    let clear_msg: Value = serde_json::from_slice(&raw1).expect("valid clear json");
    assert_eq!(clear_msg["method"], v2::METHOD_AGENT_FIREWALL_APPLY);
    let clear_intent = &clear_msg["params"]["intent"];
    assert_eq!(clear_intent["revision"], saved.revision + 1);
    assert_eq!(clear_intent["rules"].as_array().unwrap().len(), 0);
    assert_eq!(clear_intent["block_ping_v4"], false);
    assert_eq!(clear_intent["block_ping_v6"], false);
    assert_eq!(clear_intent["default_deny_v4"], false);
    assert_eq!(clear_intent["default_deny_v6"], false);

    // Next frame must be Close (opcode 8) or EOF.
    let close_res = tokio::time::timeout(Duration::from_secs(3), agent_ws.recv_frame()).await;
    match close_res {
        Ok(None) | Ok(Some((8, _))) => {}
        other => panic!("expected WS close after clear frame, got {other:?}"),
    }

    assert!(fwstore::get(&env.state.db, &uuid).unwrap().is_none());
    server_handle.abort();
}
