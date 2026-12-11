use std::collections::HashSet;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{Duration as ChronoDuration, Utc};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt;

use lite_plus_server::database::config;
use lite_plus_server::database::dbcore::DbCore;
use lite_plus_server::database::firewall as fwstore;
use lite_plus_server::nodemgt::cert;
use lite_plus_server::nodemgt::control::ControlResult;
use lite_plus_server::nodemgt::inboundcfg;
use lite_plus_server::nodemgt::models::*;
use lite_plus_server::nodemgt::store::chain::ChainUpsert;
use lite_plus_server::nodemgt::store::{UserIPView, UserPresence};
use lite_plus_server::nodemgt::sub;
use lite_plus_server::protocol::v2;
use lite_plus_server::utils::{instancekey, secretcrypt};
use lite_plus_server::web::firewall::{self, InboundFirewallOp};
use lite_plus_server::web::router::build_router;
use lite_plus_server::web::state::AppState;

fn env_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

struct TestEnvS6 {
    _env_guard: tokio::sync::MutexGuard<'static, ()>,
    _dir: TempDir,
    state: Arc<AppState>,
}

impl TestEnvS6 {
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
            .expect("grant string")
            .to_string()
    }

    async fn create_client(&self, name: &str, ipv4: &str) -> String {
        let (uuid, _token) = self
            .state
            .clients
            .create_client(name)
            .expect("create client");
        self.state
            .db
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE clients SET ipv4 = ?1, version = '0.2.2.2', remote_protocol = 2, remote_control_enabled = 1 WHERE uuid = ?2",
                    rusqlite::params![ipv4, &uuid],
                )
            })
            .expect("set ipv4");
        self.state
            .clients
            .set_mcp_capability(&uuid, true, v2::MCP_FULL_VERSION);
        uuid
    }

    async fn rpc_admin(&self, app: &Router, cookie: &str, method: &str, params: Value) -> Value {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/rpc2")
            .header(header::HOST, "localhost")
            .header(header::ORIGIN, "http://localhost")
            .header(header::COOKIE, format!("session_token={cookie}"))
            .header(header::CONTENT_TYPE, "application/json")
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
            "rpc {method} HTTP {status}: {}",
            String::from_utf8_lossy(&body)
        );
        serde_json::from_slice(&body).expect("jsonrpc response")
    }

    async fn rpc_api_key(&self, app: &Router, api_key: &str, method: &str, params: Value) -> Value {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/rpc2")
            .header(header::AUTHORIZATION, format!("Bearer {api_key}"))
            .header(header::CONTENT_TYPE, "application/json")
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
            "rpc(api_key) {method} HTTP {status}: {}",
            String::from_utf8_lossy(&body)
        );
        serde_json::from_slice(&body).expect("jsonrpc response")
    }

    async fn create_mcp_bearer(&self, app: &Router, cookie: &str, node_uuids: Vec<String>) -> String {
        let redirect_uri = "http://127.0.0.1:49999/cb";
        let reg_req = Request::builder()
            .method(Method::POST)
            .uri("/oauth/register")
            .header(header::HOST, "127.0.0.1:28777")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"client_name": "s6-mcp", "redirect_uris": [redirect_uri]}).to_string(),
            ))
            .unwrap();
        let (st, _, body) = send_req(app, reg_req).await;
        assert_eq!(st, StatusCode::CREATED, "oauth register: {}", String::from_utf8_lossy(&body));
        let client_id = serde_json::from_slice::<Value>(&body).unwrap()["client_id"]
            .as_str()
            .unwrap()
            .to_string();

        let verifier = "s6-verifier-0123456789abcdef0123456789abcdef0123456789";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let enc_redir = "http%3A%2F%2F127.0.0.1%3A49999%2Fcb";
        let az_req = Request::builder()
            .method(Method::GET)
            .uri(format!(
                "/oauth/authorize?client_id={client_id}&redirect_uri={enc_redir}&response_type=code&code_challenge={challenge}&code_challenge_method=S256&state=s6"
            ))
            .header(header::HOST, "127.0.0.1:28777")
            .body(Body::empty())
            .unwrap();
        let (st_az, hdrs_az, _) = send_req(app, az_req).await;
        assert_eq!(st_az, StatusCode::FOUND);
        let loc = hdrs_az
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let ar_id = loc
            .split("authorize=")
            .nth(1)
            .expect("authorize query param")
            .split('&')
            .next()
            .unwrap()
            .to_string();

        let all_nodes = node_uuids.is_empty();
        let ap_req = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/admin/mcp/authorization-requests/{ar_id}/approve"))
            .header(header::HOST, "localhost")
            .header(header::ORIGIN, "http://localhost")
            .header(header::COOKIE, format!("session_token={cookie}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "password": "AdminPass123",
                    "target_uuids": node_uuids,
                    "all_nodes": all_nodes,
                    "duration_minutes": 60,
                    "long_term": false,
                    "note": "s6-mcp-test"
                })
                .to_string(),
            ))
            .unwrap();
        let (st_ap, _, body_ap) = send_req(app, ap_req).await;
        assert_eq!(
            st_ap,
            StatusCode::OK,
            "mcp approve failed: {}",
            String::from_utf8_lossy(&body_ap)
        );
        let ap_val: Value = serde_json::from_slice(&body_ap).unwrap();
        let redir_url = ap_val["data"]["redirect_uri"]
            .as_str()
            .unwrap()
            .to_string();
        let code = redir_url
            .split("code=")
            .nth(1)
            .unwrap()
            .split('&')
            .next()
            .unwrap()
            .to_string();

        let tok_req = Request::builder()
            .method(Method::POST)
            .uri("/oauth/token")
            .header(header::HOST, "127.0.0.1:28777")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=authorization_code&client_id={client_id}&code={code}&redirect_uri={enc_redir}&code_verifier={verifier}"
            )))
            .unwrap();
        let (st_tok, _, body_tok) = send_req(app, tok_req).await;
        assert_eq!(st_tok, StatusCode::OK, "oauth token: {}", String::from_utf8_lossy(&body_tok));
        serde_json::from_slice::<Value>(&body_tok).unwrap()["access_token"]
            .as_str()
            .unwrap()
            .to_string()
    }
}

async fn send_req(app: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes()
        .to_vec();
    (status, headers, body)
}

fn extract_cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    for val in headers.get_all(header::SET_COOKIE) {
        let Ok(s) = val.to_str() else { continue };
        if let Some(rest) = s.strip_prefix(&prefix) {
            return Some(rest.split(';').next().unwrap_or("").to_string());
        }
    }
    None
}

// ============================================================================
// 1. inboundcfg: X25519 Reality, SS2022, Stream/Sniffing
// ============================================================================

#[tokio::test]
async fn test_s6_inboundcfg_crypto_and_stream() {
    let (priv_k, pub_k) = inboundcfg::generate_reality_keys();
    let priv_raw = URL_SAFE_NO_PAD.decode(&priv_k).expect("priv b64");
    let pub_raw = URL_SAFE_NO_PAD.decode(&pub_k).expect("pub b64");
    assert_eq!(priv_raw.len(), 32);
    assert_eq!(pub_raw.len(), 32);
    assert_ne!(priv_raw, pub_raw);
    // Verify X25519 basepoint math against RFC 7748 Section 6.1 test vector
    let alice_priv: [u8; 32] = [
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66,
        0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9,
        0x2c, 0x2a,
    ];
    let expected_pub: [u8; 32] = [
        0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7,
        0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b,
        0x4e, 0x6a,
    ];
    assert_eq!(inboundcfg::x25519_basepoint(&alice_priv), expected_pub);
    let mut priv_arr = [0u8; 32];
    priv_arr.copy_from_slice(&priv_raw);
    assert_eq!(inboundcfg::x25519_basepoint(&priv_arr).as_slice(), pub_raw.as_slice());

    let k128 = inboundcfg::generate_ss2022_key("2022-blake3-aes-128-gcm");
    assert_eq!(STANDARD.decode(&k128).unwrap().len(), 16);
    let k256 = inboundcfg::generate_ss2022_key("2022-blake3-aes-256-gcm");
    assert_eq!(STANDARD.decode(&k256).unwrap().len(), 32);
    let share_pw =
        inboundcfg::ss2022_share_password(&k128, "user-secret", "inb-1", "2022-blake3-aes-128-gcm");
    let parts: Vec<&str> = share_pw.split(':').collect();
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0], k128);
    assert_eq!(STANDARD.decode(parts[1]).unwrap().len(), 16);

    let cfg = inboundcfg::Settings {
        transport: "ws".to_string(),
        security: "reality".to_string(),
        reality_dest: "www.apple.com:443".to_string(),
        reality_server_names: "www.apple.com".to_string(),
        reality_private_key: priv_k,
        reality_public_key: pub_k,
        reality_short_id: "01ab".to_string(),
        ws_path: "/ws".to_string(),
        ws_host: "cdn.example.com".to_string(),
        sniffing: true,
        route_only: true,
        udp_fragment: Some(true),
        ..Default::default()
    };
    let stream_json = inboundcfg::stream_json(&cfg, "vless");
    let stream_v: Value = serde_json::from_str(&stream_json).unwrap();
    assert_eq!(stream_v["network"], "ws");
    assert_eq!(stream_v["security"], "reality");
    assert_eq!(stream_v["wsSettings"]["path"], "/ws");
    assert_eq!(stream_v["realitySettings"]["dest"], "www.apple.com:443");
    assert!(inboundcfg::effective_udp_fragment("vless", &cfg));

    let sniff = inboundcfg::sniffing_json(&cfg).expect("sniffing map");
    assert_eq!(sniff["enabled"], true);
    assert_eq!(sniff["routeOnly"], true);
}

// ============================================================================
// 2. cert: domain validation, TestCA, CSR verify, mock RFC 8555 ACME + CF DNS-01
// ============================================================================

#[tokio::test]
async fn test_s6_cert_validation_testca_and_mock_acme() {
    assert!(cert::validate_domain("example.com").is_ok());
    assert!(cert::validate_domain("*.sub.example.com").is_ok());
    assert!(cert::validate_domain("_acme-challenge.example.com").is_ok());
    assert!(cert::validate_domain("1.2.3.4").is_err());
    assert!(cert::validate_domain("../etc/passwd").is_err());
    assert!(cert::validate_domain("bad/host.com").is_err());

    let names = cert::issue_names("example.com", true);
    assert_eq!(names, vec!["example.com", "*.example.com"]);
    let (key_pem, csr_pem) = cert::generate_key_and_csr(&names).expect("gen csr");
    assert!(key_pem.contains("RSA PRIVATE KEY"));
    assert!(csr_pem.contains("CERTIFICATE REQUEST"));
    assert!(cert::csr_names_match(&csr_pem, &names).is_ok());
    assert!(cert::csr_names_match(&csr_pem, &["other.com".to_string()]).is_err());

    let test_ca = cert::issue_local_test_ca("example.com", &csr_pem).expect("test ca");
    assert_eq!(test_ca.issuer, "lite-nodemgt-test-ca");
    assert!(!test_ca.fingerprint.is_empty());
    assert!(test_ca.chain_pem.matches("BEGIN CERTIFICATE").count() == 2);

    // Mock RFC 8555 ACME v2 + Cloudflare DNS-01 HTTP server
    #[derive(Clone)]
    struct MockState {
        base: String,
        leaf_pem: String,
        txt_created: Arc<std::sync::Mutex<Vec<(String, String)>>>,
        txt_deleted: Arc<std::sync::Mutex<Vec<String>>>,
        order_status: Arc<std::sync::Mutex<String>>,
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let txt_created = Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));
    let txt_deleted = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));

    let mock_state = MockState {
        base: base.clone(),
        leaf_pem: test_ca.chain_pem.clone(),
        txt_created: Arc::clone(&txt_created),
        txt_deleted: Arc::clone(&txt_deleted),
        order_status: Arc::new(std::sync::Mutex::new("pending".to_string())),
    };

    let mock_app = Router::new()
        .route(
            "/directory",
            get(|State(s): State<MockState>| async move {
                Json(json!({
                    "newNonce": format!("{}/new-nonce", s.base),
                    "newAccount": format!("{}/new-acct", s.base),
                    "newOrder": format!("{}/new-order", s.base),
                }))
            }),
        )
        .route(
            "/new-nonce",
            axum::routing::head(|| async {
                ([(header::HeaderName::from_static("replay-nonce"), "nonce-1")], StatusCode::OK)
            })
            .get(|| async {
                ([(header::HeaderName::from_static("replay-nonce"), "nonce-1")], StatusCode::OK)
            }),
        )
        .route(
            "/new-acct",
            post(|State(s): State<MockState>| async move {
                (
                    StatusCode::CREATED,
                    [
                        (header::HeaderName::from_static("replay-nonce"), "nonce-2".to_string()),
                        (header::LOCATION, format!("{}/acct/1", s.base)),
                    ],
                    Json(json!({"status": "valid"})),
                )
            }),
        )
        .route(
            "/new-order",
            post(|State(s): State<MockState>| async move {
                (
                    StatusCode::CREATED,
                    [
                        (header::HeaderName::from_static("replay-nonce"), "nonce-3".to_string()),
                        (header::LOCATION, format!("{}/order/1", s.base)),
                    ],
                    Json(json!({
                        "status": "pending",
                        "authorizations": [format!("{}/authz/1", s.base)],
                        "finalize": format!("{}/finalize/1", s.base),
                    })),
                )
            }),
        )
        .route(
            "/authz/1",
            post(|State(s): State<MockState>| async move {
                let st = s.order_status.lock().unwrap().clone();
                let authz_st = if st == "pending" { "pending" } else { "valid" };
                (
                    StatusCode::OK,
                    [(header::HeaderName::from_static("replay-nonce"), "nonce-4")],
                    Json(json!({
                        "status": authz_st,
                        "identifier": {"type": "dns", "value": "example.com"},
                        "challenges": [{
                            "type": "dns-01",
                            "status": authz_st,
                            "url": format!("{}/chall/1", s.base),
                            "token": "tok-acme-12345",
                        }],
                    })),
                )
            }),
        )
        .route(
            "/chall/1",
            post(|State(s): State<MockState>| async move {
                *s.order_status.lock().unwrap() = "ready".to_string();
                (
                    StatusCode::OK,
                    [(header::HeaderName::from_static("replay-nonce"), "nonce-5")],
                    Json(json!({"status": "valid"})),
                )
            }),
        )
        .route(
            "/order/1",
            post(|State(s): State<MockState>| async move {
                let st = s.order_status.lock().unwrap().clone();
                let mut body = json!({
                    "status": st,
                    "finalize": format!("{}/finalize/1", s.base),
                });
                if st == "valid" {
                    body["certificate"] = json!(format!("{}/cert/1", s.base));
                }
                (
                    StatusCode::OK,
                    [(header::HeaderName::from_static("replay-nonce"), "nonce-6")],
                    Json(body),
                )
            }),
        )
        .route(
            "/finalize/1",
            post(|State(s): State<MockState>| async move {
                *s.order_status.lock().unwrap() = "valid".to_string();
                (
                    StatusCode::OK,
                    [(header::HeaderName::from_static("replay-nonce"), "nonce-7")],
                    Json(json!({
                        "status": "valid",
                        "certificate": format!("{}/cert/1", s.base),
                    })),
                )
            }),
        )
        .route(
            "/cert/1",
            post(|State(s): State<MockState>| async move {
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/pem-certificate-chain")],
                    s.leaf_pem,
                )
            }),
        )
        // Mock Cloudflare DNS API
        .route(
            "/cf/zones",
            get(|| async {
                Json(json!({
                    "success": true,
                    "result": [{"id": "zone-1", "name": "example.com"}]
                }))
            }),
        )
        .route(
            "/cf/zones/zone-1/dns_records",
            post(|State(s): State<MockState>, Json(v): Json<Value>| async move {
                let name = v["name"].as_str().unwrap_or("").to_string();
                let content = v["content"].as_str().unwrap_or("").to_string();
                s.txt_created.lock().unwrap().push((name, content));
                Json(json!({"success": true, "result": {"id": "rec-1"}}))
            }),
        )
        .route(
            "/cf/zones/zone-1/dns_records/rec-1",
            axum::routing::delete(|State(s): State<MockState>| async move {
                s.txt_deleted.lock().unwrap().push("rec-1".to_string());
                Json(json!({"success": true}))
            }),
        )
        .with_state(mock_state);

    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_app).await;
    });

    let acme_res = cert::issue_acme(cert::Request {
        domain: "example.com".to_string(),
        names: vec!["example.com".to_string()],
        cover_wildcard: false,
        email: "ops@example.com".to_string(),
        directory: format!("{base}/directory"),
        csr_pem: csr_pem.clone(),
        cf: cert::Cloudflare {
            api_token: "cf-tok-test".to_string(),
            zone_id: "zone-1".to_string(),
            zone_name: "example.com".to_string(),
            api_base_override: Some(format!("{base}/cf")),
        },
        dns_txt_override: Some(vec!["*".to_string()]),
    })
    .await
    .expect("mock ACME v2 + Cloudflare DNS-01 issuance");
    assert!(acme_res.chain_pem.contains("BEGIN CERTIFICATE"));
    assert!(!acme_res.fingerprint.is_empty());
    assert_eq!(txt_created.lock().unwrap().len(), 1);
    assert_eq!(txt_created.lock().unwrap()[0].0, "_acme-challenge");
    assert_eq!(txt_deleted.lock().unwrap().as_slice(), &["rec-1"]);
    srv.abort();
}

// ============================================================================
// 3. store: chains, relay consolidation, secret encryption, cascade delete_client_db
// ============================================================================

#[tokio::test]
async fn test_s6_store_chains_cascade_delete_and_secret_masking() {
    let env = TestEnvS6::new().await;
    let st = &env.state.nodemgt_store;
    let front_node = env.create_client("front-hk", "198.51.100.10").await;
    let land_node = env.create_client("land-us", "198.51.100.20").await;

    let (priv_k, pub_k) = inboundcfg::generate_reality_keys();
    let front_cfg = inboundcfg::Settings {
        security: "reality".to_string(),
        reality_dest: "www.apple.com:443".to_string(),
        reality_server_names: "www.apple.com".to_string(),
        reality_private_key: priv_k.clone(),
        reality_public_key: pub_k.clone(),
        reality_short_id: "abcd".to_string(),
        ..Default::default()
    };
    let mut front_inb = Inbound {
        node_uuid: front_node.clone(),
        core: CORE_XRAY.to_string(),
        name: "HK-Entry".to_string(),
        protocol: "vless".to_string(),
        listen: "0.0.0.0".to_string(),
        port: 8443,
        settings_json: serde_json::to_string(&front_cfg).unwrap(),
        stream_json: inboundcfg::stream_json(&front_cfg, "vless"),
        enabled: true,
        ..Default::default()
    };
    st.upsert_inbound(&mut front_inb).expect("upsert front");

    // Verify private key is encrypted at rest in SQLite
    let raw_settings: String = env
        .state
        .db
        .with_conn(|conn| {
            conn.query_row(
                "SELECT settings_json FROM nodemgt_inbounds WHERE id = ?1",
                rusqlite::params![&front_inb.id],
                |r| r.get(0),
            )
        })
        .unwrap();
    assert!(
        !raw_settings.contains(&priv_k),
        "reality private key must be encrypted in SQLite"
    );
    assert!(raw_settings.contains("enc:v1:"));
    let loaded = st.get_inbound(&front_inb.id).unwrap();
    assert!(loaded.settings_json.contains(&priv_k));

    let (land_priv, land_pub) = inboundcfg::generate_reality_keys();
    let land_cfg = inboundcfg::Settings {
        security: "reality".to_string(),
        public_host: "198.51.100.20".to_string(),
        reality_dest: "www.apple.com:443".to_string(),
        reality_server_names: "www.apple.com".to_string(),
        reality_private_key: land_priv,
        reality_public_key: land_pub,
        reality_short_id: "1234".to_string(),
        ..Default::default()
    };
    let mut land_inb = Inbound {
        node_uuid: land_node.clone(),
        core: CORE_XRAY.to_string(),
        name: "US-Exit".to_string(),
        protocol: "vless".to_string(),
        listen: "0.0.0.0".to_string(),
        port: 9443,
        settings_json: serde_json::to_string(&land_cfg).unwrap(),
        stream_json: inboundcfg::stream_json(&land_cfg, "vless"),
        enabled: true,
        ..Default::default()
    };
    st.upsert_inbound(&mut land_inb).expect("upsert land");

    // Upsert forward chain front -> land
    let (chain_view, affected) = st
        .upsert_chain(ChainUpsert {
            name: "HK-to-US".to_string(),
            strategy: "none".to_string(),
            landing_inbound_ids: vec![land_inb.id.clone()],
            source_inbound_ids: vec![front_inb.id.clone()],
            enabled: Some(true),
            ..Default::default()
        })
        .expect("upsert chain");
    assert_eq!(chain_view.sources.len(), 1);
    assert_eq!(chain_view.landings.len(), 1);
    assert!(affected.contains(&front_node));
    assert!(affected.contains(&land_node));

    // Shared relay user was created, and subscriptions hide relay users
    let users = st.list_users("").unwrap();
    let relay = users
        .iter()
        .find(|u| is_relay_user(&u.kind, &u.username))
        .expect("relay user created");
    assert!(st.ensure_subscription(&relay.id).is_err());
    st.hide_relay_subscriptions().unwrap();

    // Node snapshot on front_node contains managed outbound + route + inbound
    let snap = st.node_snapshot(&front_node).unwrap();
    assert_eq!(snap["inbounds"].as_array().unwrap().len(), 1);
    assert_eq!(snap["outbounds"].as_array().unwrap().len(), 1);
    assert_eq!(snap["routes"].as_array().unwrap().len(), 1);

    // Deleting land_node via database::clients::delete_client_db atomically cleans nodemgt rows & detaches chains
    env.state
        .clients
        .delete_client_db(&land_node)
        .expect("delete land client");
    assert!(st.list_inbounds(&land_node).unwrap().is_empty());
    let chains_after = st.list_chain_views("").unwrap();
    assert!(
        chains_after.is_empty(),
        "chain with sole landing deleted should be removed"
    );
    assert!(
        st.list_outbounds(&front_node).unwrap().is_empty(),
        "managed relay outbound on front_node should be cleaned up"
    );
}

// ============================================================================
// 4. control & ops: applyConfig, needCSR (encrypted!), TestCA, probe, usage decile & reset
// ============================================================================

#[tokio::test]
async fn test_s6_control_ops_usage_decile_reset_and_cert_lifecycle() {
    let env = TestEnvS6::new().await;
    let st = &env.state.nodemgt_store;
    let ctrl = &env.state.nodemgt_control;
    let ops = &env.state.nodemgt_ops;

    let node_a = env.create_client("node-a", "203.0.113.10").await;
    let node_b = env.create_client("node-b", "203.0.113.20").await;

    // Create inbound on node_a and node_b
    let mut inb_a = Inbound {
        node_uuid: node_a.clone(),
        core: CORE_XRAY.to_string(),
        name: "A-VLESS".to_string(),
        protocol: "vless".to_string(),
        listen: "0.0.0.0".to_string(),
        port: 1443,
        enabled: true,
        ..Default::default()
    };
    st.upsert_inbound(&mut inb_a).unwrap();
    let mut inb_b = Inbound {
        node_uuid: node_b.clone(),
        core: CORE_XRAY.to_string(),
        name: "B-VLESS".to_string(),
        protocol: "vless".to_string(),
        listen: "0.0.0.0".to_string(),
        port: 2443,
        enabled: true,
        ..Default::default()
    };
    st.upsert_inbound(&mut inb_b).unwrap();

    // Create plan & user, assign, verify grants + ledger + usage decile cross-node push
    let mut plan = Plan {
        name: "Pro-10G".to_string(),
        traffic_bytes: 1000,
        duration_days: 30,
        rate_limit_bps: 10_000_000,
        device_limit: 2,
        ..Default::default()
    };
    st.upsert_plan(&mut plan).unwrap();

    let mut user = NodeUser {
        username: "alice".to_string(),
        display_name: "Alice".to_string(),
        status: USER_ACTIVE.to_string(),
        ..Default::default()
    };
    st.upsert_user(&mut user).unwrap();
    st.replace_grants(&user.id, &[inb_a.id.clone(), inb_b.id.clone()])
        .unwrap();
    let _cred = st.issue_credential(&user.id, "vless", "", None).unwrap();

    let now = Utc::now();
    let asg = ops.assign("admin", &user.id, &plan.id, "op-asg-1", now).unwrap();
    assert_eq!(asg.traffic_bytes, 1000);
    // Idempotent replay
    let asg_dup = ops.assign("admin", &user.id, &plan.id, "op-asg-1", now).unwrap();
    assert_eq!(asg_dup.id, asg.id);

    // Record usage from node_a crossing 10% decile (0 -> 150 of 1000): pushes syncQuota to node_b
    ops.record_usage_from_node(&node_a, &user.id, 150, "batch-1")
        .unwrap();
    // Duplicate batch is ignored
    ops.record_usage_from_node(&node_a, &user.id, 150, "batch-1")
        .unwrap();
    let u_after = st.get_user(&user.id).unwrap();
    assert_eq!(u_after.used_bytes, 150);
    let cmds_b = st.pending_commands(&node_b).unwrap();
    assert!(
        cmds_b.iter().any(|c| c.kind == "syncQuota"),
        "crossing decile on node_a must enqueue syncQuota on peer node_b"
    );

    // Presence tracking & clear_user_ips
    ops.record_presence_from_node(
        &node_a,
        &[UserPresence {
            user_id: user.id.clone(),
            online: true,
            ips: vec![UserIPView {
                ip: "198.51.100.55".to_string(),
                seen_at: now,
            }],
        }],
    )
    .unwrap();
    let uview = st.get_user_view(&user.id).unwrap();
    assert_eq!(uview.online_ips.len(), 1);
    st.clear_user_ips(&user.id).unwrap();
    assert!(st.get_user_view(&user.id).unwrap().online_ips.is_empty());

    // Topup, disable
    ops.topup("admin", &user.id, "op-top-1", 500).unwrap();
    assert_eq!(st.get_user(&user.id).unwrap().quota_bytes, 1500);
    ops.disable("admin", &user.id, "op-dis-1").unwrap();
    assert_eq!(st.get_user(&user.id).unwrap().status, USER_DISABLED);

    // Encrypted needCSR -> handle_result(CSR) -> TestCA -> applyCert -> handle_result(applied) -> issued
    let mut c_row = Certificate {
        node_uuid: node_a.clone(),
        domain: "edge.example.com".to_string(),
        share_domain: "edge.example.com".to_string(),
        cover_wildcard: false,
        auto_renew: true,
        ..Default::default()
    };
    ctrl.request_acme(&mut c_row, true).expect("request_acme");
    assert_eq!(c_row.status, CERT_PENDING);
    // Verify needCSR command enqueued and can also be opened when encrypted (fix for Go openNeedCSR bug)
    let pending_cmds = st.pending_commands(&node_a).unwrap();
    let need_csr_cmd = pending_cmds
        .iter()
        .find(|c| c.kind == "needCSR")
        .expect("needCSR command");
    let encrypted_need = secretcrypt::encrypt(&need_csr_cmd.payload_json).unwrap();
    env.state
        .db
        .with_conn(|conn| {
            conn.execute(
                "UPDATE nodemgt_control_commands SET payload_json = ?1 WHERE operation_id = ?2",
                rusqlite::params![&encrypted_need, &need_csr_cmd.operation_id],
            )
        })
        .unwrap();

    let (_priv_k, csr_pem) =
        cert::generate_key_and_csr(&["edge.example.com".to_string()]).expect("csr");
    ctrl.handle_result(ControlResult {
        node_uuid: node_a.clone(),
        operation_id: need_csr_cmd.operation_id.clone(),
        status: CMD_APPLIED.to_string(),
        csr_pem,
        ..Default::default()
    })
    .await
    .expect("handle needCSR result (decrypts enc:v1: payload)");

    // Server must have issued TestCA cert and enqueued applyCert (encrypted at rest in SQLite!)
    let pending_after = st.pending_commands(&node_a).unwrap();
    let apply_cert_cmd = pending_after
        .iter()
        .find(|c| c.kind == "applyCert")
        .expect("applyCert command enqueued");
    assert!(
        apply_cert_cmd.payload_json.starts_with("enc:v1:"),
        "applyCert payload must be encrypted at rest"
    );
    let opened_apply = secretcrypt::decrypt(&apply_cert_cmd.payload_json).unwrap();
    let apply_v: Value = serde_json::from_str(&opened_apply).unwrap();
    assert!(apply_v["chain_pem"]
        .as_str()
        .unwrap()
        .contains("BEGIN CERTIFICATE"));

    // Agent ACKs applyCert -> certificate becomes issued
    ctrl.handle_result(ControlResult {
        node_uuid: node_a.clone(),
        operation_id: apply_cert_cmd.operation_id.clone(),
        status: CMD_APPLIED.to_string(),
        ..Default::default()
    })
    .await
    .expect("handle applyCert ack");
    let issued_cert = st.get_cert(&c_row.id).unwrap();
    assert_eq!(issued_cert.status, CERT_ISSUED);
    assert_eq!(issued_cert.issuer, "lite-nodemgt-test-ca");

    // bind_file_cert
    let mut file_cert = Certificate {
        node_uuid: node_a.clone(),
        domain: "file.example.com".to_string(),
        cert_path: "/etc/ssl/file.crt".to_string(),
        key_path: "/etc/ssl/file.key".to_string(),
        ..Default::default()
    };
    ctrl.bind_file_cert(&mut file_cert).expect("bind_file_cert");
    let file_cmd = st
        .pending_commands(&node_a)
        .unwrap()
        .into_iter()
        .find(|c| c.kind == "applyConfig")
        .expect("applyConfig command for bind_file_cert");
    ctrl.handle_result(ControlResult {
        node_uuid: node_a.clone(),
        operation_id: file_cmd.operation_id,
        status: CMD_APPLIED.to_string(),
        cert_id: file_cert.id.clone(),
        fingerprint: "sha256:abc".to_string(),
        issuer: "Manual".to_string(),
        not_after: Some(Utc::now() + ChronoDuration::days(180)),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(st.get_cert(&file_cert.id).unwrap().status, CERT_ISSUED);

    // probe_outbound waiter + complete_probe roundtrip (simulate offline -> error)
    let offline_probe = ctrl
        .probe_outbound(&node_a, CORE_XRAY, "direct", Duration::from_secs(1))
        .await;
    assert!(!offline_probe.ok);
    assert!(offline_probe.error.contains("offline"));
}

// ============================================================================
// 5. sub + subhttp + subtpl (real helper) + SSRF guard + dedicated port + reuse-root
// ============================================================================

#[tokio::test]
async fn test_s6_sub_subhttp_subtpl_ssrf_and_reuse_root() {
    let env = TestEnvS6::new().await;
    let app = env.router();
    let cookie = env.login_admin(&app).await;
    let node = env.create_client("sg-node", "198.51.100.33").await;

    // Create Reality inbound + user + grant + credential + subscription
    let inb_resp = env
        .rpc_admin(
            &app,
            &cookie,
            "admin:nodemgt.inbound.upsert",
            json!({
                "node_uuid": node,
                "core": "xray",
                "name": "SG-Reality",
                "protocol": "vless",
                "port": 443,
                "security": "reality",
                "public_host": "198.51.100.33",
                "enabled": true
            }),
        )
        .await;
    assert!(inb_resp.get("error").is_none(), "inbound.upsert: {inb_resp}");
    let inb_id = inb_resp["result"]["id"].as_str().unwrap().to_string();

    // Also create a Shadowsocks inbound so Surge (which does not support VLESS+Reality) renders a node too
    let ss_resp = env
        .rpc_admin(
            &app,
            &cookie,
            "admin:nodemgt.inbound.upsert",
            json!({
                "node_uuid": node,
                "core": "xray",
                "name": "SG-SS",
                "protocol": "shadowsocks",
                "port": 8388,
                "ss_method": "aes-256-gcm",
                "public_host": "198.51.100.33",
                "enabled": true
            }),
        )
        .await;
    assert!(ss_resp.get("error").is_none(), "ss inbound.upsert: {ss_resp}");
    let ss_id = ss_resp["result"]["id"].as_str().unwrap().to_string();

    let user_resp = env
        .rpc_admin(
            &app,
            &cookie,
            "admin:nodemgt.user.upsert",
            json!({
                "username": "bob",
                "display_name": "Bob",
                "quota_bytes": 1073741824,
                "inbound_ids": [inb_id, ss_id],
            }),
        )
        .await;
    assert!(user_resp.get("error").is_none(), "user.upsert: {user_resp}");
    let user_id = user_resp["result"]["id"].as_str().unwrap().to_string();

    let sub_list = env
        .rpc_admin(&app, &cookie, "admin:nodemgt.subscription.list", json!({}))
        .await;
    assert!(sub_list.get("error").is_none(), "sub.list: {sub_list}");
    let subs = sub_list["result"].as_array().unwrap();
    let bob_sub = subs
        .iter()
        .find(|s| s["user_id"] == user_id)
        .expect("bob subscription auto-created");
    let bob_sub_id = bob_sub["id"].as_str().unwrap().to_string();
    let token = bob_sub["token"].as_str().unwrap().to_string();
    assert!(!token.is_empty());

    // Configure custom sub path & publish metadata
    let set_resp = env
        .rpc_admin(
            &app,
            &cookie,
            "admin:nodemgt.settings.set",
            json!({
                "sub_path": "/my-sub",
                "sub_publish_name": true,
                "sub_publish_userinfo": true,
            }),
        )
        .await;
    assert!(set_resp.get("error").is_none(), "settings.set: {set_resp}");

    // 5a. Fetch V2Ray Base64 through main router subhttp::gate_middleware
    let req_v2 = Request::builder()
        .method(Method::GET)
        .uri(format!("/my-sub/{token}?target=v2ray"))
        .body(Body::empty())
        .unwrap();
    let (st_v2, hdrs_v2, body_v2) = send_req(&app, req_v2).await;
    assert_eq!(st_v2, StatusCode::OK, "v2ray sub failed: {}", String::from_utf8_lossy(&body_v2));
    assert!(hdrs_v2.get("subscription-userinfo").is_some());
    assert!(hdrs_v2.get("profile-title").is_some());
    assert!(hdrs_v2.get(header::CONTENT_DISPOSITION).is_some());
    let decoded = String::from_utf8(STANDARD.decode(String::from_utf8_lossy(&body_v2).trim()).unwrap()).unwrap();
    assert!(decoded.starts_with("vless://"), "decoded={decoded}");
    assert!(decoded.contains("SG-Reality"));

    // 5b. Real lite-plus-helper rendering for mihomo, sing-box, loon, surge
    for (target_q, expected_marker, expected_node) in [
        ("mihomo", "proxies:", "SG-Reality"),
        ("sing-box", "\"outbounds\"", "SG-Reality"),
        ("loon", "[Proxy]", "SG-Reality"),
        ("surge", "[Proxy]", "SG-SS"),
    ] {
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("/my-sub/{token}?target={target_q}"))
            .body(Body::empty())
            .unwrap();
        let (st, _, body) = send_req(&app, req).await;
        let text = String::from_utf8_lossy(&body);
        assert_eq!(st, StatusCode::OK, "target={target_q} status={st} body={text}");
        assert!(
            text.contains(expected_marker) && text.contains(expected_node),
            "target={target_q} missing marker/node: {text}"
        );
    }

    // 5c. Custom template upsert + bind (global vs subscription precedence) + preview
    let custom_yaml = "mixed-port: 7899\nmode: rule\nproxies: []\nproxy-groups:\n  - name: CUSTOM_GRP\n    type: select\n    include-all: true\nrules:\n  - MATCH,CUSTOM_GRP\n";
    let tpl_resp = env
        .rpc_admin(
            &app,
            &cookie,
            "admin:nodemgt.template.upsert",
            json!({
                "name": "Custom-Clash",
                "kind": "clash",
                "content": custom_yaml,
            }),
        )
        .await;
    assert!(tpl_resp.get("error").is_none(), "template.upsert: {tpl_resp}");
    let tpl_id = tpl_resp["result"]["id"].as_str().unwrap().to_string();

    let bind_resp = env
        .rpc_admin(
            &app,
            &cookie,
            "admin:nodemgt.template.bind",
            json!({
                "scope": "global",
                "client": "mihomo",
                "template_id": tpl_id,
            }),
        )
        .await;
    assert!(bind_resp.get("error").is_none(), "template.bind: {bind_resp}");

    let req_custom = Request::builder()
        .method(Method::GET)
        .uri(format!("/my-sub/{token}?target=mihomo"))
        .body(Body::empty())
        .unwrap();
    let (st_c, _, body_c) = send_req(&app, req_custom).await;
    assert_eq!(st_c, StatusCode::OK);
    let text_c = String::from_utf8_lossy(&body_c);
    assert!(text_c.contains("CUSTOM_GRP") && text_c.contains("7899"), "body={text_c}");

    let prev_resp = env
        .rpc_admin(
            &app,
            &cookie,
            "admin:nodemgt.template.preview",
            json!({
                "subscription_id": bob_sub_id,
                "target": "mihomo",
                "template": {
                    "kind": "clash",
                    "content": custom_yaml,
                },
            }),
        )
        .await;
    assert!(prev_resp.get("error").is_none(), "template.preview: {prev_resp}");
    assert!(prev_resp["result"]["body"]
        .as_str()
        .unwrap()
        .contains("CUSTOM_GRP"));

    // 5d. SSRF guard on expand_extras: blocks private/loopback by default, allows when test hook set
    sub::set_allow_loopback_for_test(false);
    let (_links_priv, status_priv) = sub::expand_extras(
        &[UserExtraLink {
            id: "ex-1".to_string(),
            kind: EXTRA_LINK_KIND_SUBSCRIPTION.to_string(),
            value: "http://169.254.169.254/latest/meta-data".to_string(),
            enabled: true,
            ..Default::default()
        }],
        "",
        None,
    )
    .await;
    assert_eq!(status_priv.len(), 1);
    assert!(
        status_priv[0].err.contains("blocked"),
        "expected SSRF block, got {:?}",
        status_priv[0].err
    );

    let extra_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let extra_addr = extra_listener.local_addr().unwrap();
    let extra_srv = tokio::spawn(async move {
        let app = Router::new().route(
            "/extra",
            get(|| async {
                STANDARD.encode("vless://11111111-1111-1111-1111-111111111111@203.0.113.9:443#ExtraNode")
            }),
        );
        let _ = axum::serve(extra_listener, app).await;
    });
    let extra_url = format!("http://{extra_addr}/extra");
    // Blocked when loopback disabled
    let (blocked_links, blocked_status) = sub::expand_extras(
        &[UserExtraLink {
            id: "ex-loop".to_string(),
            kind: EXTRA_LINK_KIND_SUBSCRIPTION.to_string(),
            value: extra_url.clone(),
            enabled: true,
            ..Default::default()
        }],
        "",
        None,
    )
    .await;
    assert!(blocked_links.is_empty());
    assert!(blocked_status[0].err.contains("blocked"));

    // Allowed with test loopback flag (different query key to bypass 30s neg cache)
    sub::set_allow_loopback_for_test(true);
    let (ok_links, ok_status) = sub::expand_extras(
        &[UserExtraLink {
            id: "ex-loop-ok".to_string(),
            kind: EXTRA_LINK_KIND_SUBSCRIPTION.to_string(),
            value: format!("{extra_url}?allow=1"),
            name_prefix: "[Ext] ".to_string(),
            enabled: true,
            ..Default::default()
        }],
        "",
        None,
    )
    .await;
    sub::set_allow_loopback_for_test(false);
    extra_srv.abort();
    assert!(ok_status[0].err.is_empty(), "err={}", ok_status[0].err);
    assert_eq!(ok_links.len(), 1);
    assert!(ok_links[0].contains("Ext"));

    // 5e. Dedicated sub_listen_port HTTP listener
    let free_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sub_port = free_l.local_addr().unwrap().port();
    drop(free_l);
    let set_port = env
        .rpc_admin(
            &app,
            &cookie,
            "admin:nodemgt.settings.set",
            json!({
                "sub_listen_port": sub_port,
            }),
        )
        .await;
    assert!(set_port.get("error").is_none(), "set sub_listen_port: {set_port}");
    env.state.nodemgt_subhttp.start().await.expect("start subhttp");
    let http_cli = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let ded_resp = http_cli
        .get(format!("http://127.0.0.1:{sub_port}/my-sub/{token}?target=v2ray"))
        .send()
        .await
        .expect("dedicated subhttp GET");
    assert_eq!(ded_resp.status(), reqwest::StatusCode::OK);
    let ded_body = ded_resp.text().await.unwrap();
    let ded_dec = String::from_utf8(STANDARD.decode(ded_body.trim()).unwrap()).unwrap();
    assert!(ded_dec.contains("SG-Reality"));
    env.state.nodemgt_subhttp.shutdown().await;

    // 5f. POST /api/admin/settings/https/reuse-root (0 certs -> 400, 2 certs -> need_pick, explicit id -> writes files)
    let reuse_empty = Request::builder()
        .method(Method::POST)
        .uri("/api/admin/settings/https/reuse-root")
        .header(header::COOKIE, format!("session_token={cookie}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let (st_e, _, _) = send_req(&app, reuse_empty).await;
    assert_eq!(st_e, StatusCode::BAD_REQUEST);

    // Issue two local TestCA root certs directly
    let mut rc1 = RootCertificate {
        domain: "alpha.example.com".to_string(),
        auto_renew: true,
        ..Default::default()
    };
    env.state.nodemgt_store.upsert_root_cert(&mut rc1).unwrap();
    env.state
        .nodemgt_control
        .issue_root_cert(&mut rc1, true)
        .await
        .expect("issue rc1");

    let mut rc2 = RootCertificate {
        domain: "beta.example.com".to_string(),
        auto_renew: true,
        ..Default::default()
    };
    env.state.nodemgt_store.upsert_root_cert(&mut rc2).unwrap();
    env.state
        .nodemgt_control
        .issue_root_cert(&mut rc2, true)
        .await
        .expect("issue rc2");

    // 2 issued root certs without id -> need_pick: true
    let reuse_pick = Request::builder()
        .method(Method::POST)
        .uri("/api/admin/settings/https/reuse-root")
        .header(header::COOKIE, format!("session_token={cookie}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let (st_p, _, body_p) = send_req(&app, reuse_pick).await;
    assert_eq!(st_p, StatusCode::OK);
    let pick_v: Value = serde_json::from_slice(&body_p).unwrap();
    assert_eq!(pick_v["data"]["need_pick"], true);
    assert_eq!(pick_v["data"]["certs"].as_array().unwrap().len(), 2);

    // Pick rc1 explicitly -> writes cert & key files inside data_dir/https-certs
    let reuse_ok = Request::builder()
        .method(Method::POST)
        .uri("/api/admin/settings/https/reuse-root")
        .header(header::COOKIE, format!("session_token={cookie}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({"id": rc1.id}).to_string()))
        .unwrap();
    let (st_ok, _, body_ok) = send_req(&app, reuse_ok).await;
    assert_eq!(st_ok, StatusCode::OK, "reuse-root ok: {}", String::from_utf8_lossy(&body_ok));
    let ok_v: Value = serde_json::from_slice(&body_ok).unwrap();
    let cert_path = ok_v["data"]["settings"]["https_certificate_path"]
        .as_str()
        .unwrap();
    let key_path = ok_v["data"]["settings"]["https_private_key_path"]
        .as_str()
        .unwrap();
    assert!(std::path::Path::new(cert_path).exists());
    assert!(std::path::Path::new(key_path).exists());
    assert_eq!(ok_v["data"]["domain"], "alpha.example.com");
    let _ = std::fs::remove_file(cert_path);
    let _ = std::fs::remove_file(key_path);
}

// ============================================================================
// 6. web/firewall link: planned_inbound_firewall_op, exec grant check, unlink
// ============================================================================

#[tokio::test]
async fn test_s6_firewall_inbound_link_and_grant() {
    let env = TestEnvS6::new().await;
    let app = env.router();
    let cookie = env.login_admin(&app).await;
    let node = env.create_client("fw-node", "198.51.100.77").await;

    // Unit check of planned_inbound_firewall_op transitions
    let prev = Inbound {
        id: "inb-1".to_string(),
        node_uuid: node.clone(),
        protocol: "vless".to_string(),
        port: 443,
        enabled: true,
        settings_json: r#"{"stack":"dual","transport":"tcp"}"#.to_string(),
        ..Default::default()
    };
    let next_same = prev.clone();
    let cfg_same = inboundcfg::parse(&next_same.settings_json);
    assert_eq!(
        firewall::planned_inbound_firewall_op(true, Some(true), Some(&prev), &next_same, &cfg_same),
        InboundFirewallOp::None
    );
    let mut next_port = prev.clone();
    next_port.port = 8443;
    assert_eq!(
        firewall::planned_inbound_firewall_op(true, Some(true), Some(&prev), &next_port, &cfg_same),
        InboundFirewallOp::Link
    );
    assert_eq!(
        firewall::planned_inbound_firewall_op(true, Some(false), Some(&prev), &next_same, &cfg_same),
        InboundFirewallOp::Unlink
    );

    // Calling inbound.upsert with firewall_allow=true without grant fails with PERMISSION_DENIED
    let no_grant = env
        .rpc_admin(
            &app,
            &cookie,
            "admin:nodemgt.inbound.upsert",
            json!({
                "node_uuid": node,
                "core": "xray",
                "name": "FW-VLESS",
                "protocol": "vless",
                "port": 443,
                "enabled": true,
                "firewall_allow": true,
                "page_id": "p-fw",
            }),
        )
        .await;
    assert!(
        no_grant.get("error").is_some(),
        "expected grant/permission error when firewall_allow=true without grant: {no_grant}"
    );

    // Local drop when node no longer exists
    let intent = v2::FirewallIntent {
        rules: vec![v2::FirewallRule {
            id: "r-inb".to_string(),
            enabled: true,
            action: v2::FIREWALL_ACTION_ALLOW.to_string(),
            protocol: v2::FIREWALL_PROTO_TCP.to_string(),
            port: "443".to_string(),
            stack: "ipv4".to_string(),
            origin: v2::FIREWALL_ORIGIN_INBOUND.to_string(),
            priority: 100,
            inbound_id: "inb-orphan".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };
    fwstore::save_intent(&env.state.db, "deleted-node", intent).unwrap();
    env.state
        .firewall
        .unlink_inbound("deleted-node", "inb-orphan")
        .await
        .expect("unlink orphan local drop");
    let after = fwstore::get(&env.state.db, "deleted-node").unwrap().unwrap();
    assert!(fwstore::intent_from_row(Some(&after)).rules.is_empty());
}

// ============================================================================
// 7. JSON-RPC2: all 55 admin:nodemgt.* methods registered + API-key denial + CRUD
// ============================================================================

#[tokio::test]
async fn test_s6_rpc2_55_methods_and_auth_boundaries() {
    let env = TestEnvS6::new().await;
    let app = env.router();
    let cookie = env.login_admin(&app).await;

    let expected_55 = [
        "admin:nodemgt.inbound.list",
        "admin:nodemgt.inbound.upsert",
        "admin:nodemgt.inbound.reorder",
        "admin:nodemgt.inbound.delete",
        "admin:nodemgt.outbound.list",
        "admin:nodemgt.outbound.upsert",
        "admin:nodemgt.outbound.delete",
        "admin:nodemgt.outbound.test",
        "admin:nodemgt.route.list",
        "admin:nodemgt.route.upsert",
        "admin:nodemgt.route.delete",
        "admin:nodemgt.chain.list",
        "admin:nodemgt.chain.upsert",
        "admin:nodemgt.chain.delete",
        "admin:nodemgt.chain.test",
        "admin:nodemgt.user.list",
        "admin:nodemgt.user.upsert",
        "admin:nodemgt.user.delete",
        "admin:nodemgt.user.setStatus",
        "admin:nodemgt.user.clearIPs",
        "admin:nodemgt.credential.issue",
        "admin:nodemgt.credential.rotate",
        "admin:nodemgt.credential.revoke",
        "admin:nodemgt.plan.list",
        "admin:nodemgt.plan.upsert",
        "admin:nodemgt.plan.delete",
        "admin:nodemgt.assignment.assign",
        "admin:nodemgt.assignment.renew",
        "admin:nodemgt.assignment.topup",
        "admin:nodemgt.assignment.modify",
        "admin:nodemgt.cert.list",
        "admin:nodemgt.cert.request",
        "admin:nodemgt.cert.renew",
        "admin:nodemgt.cert.delete",
        "admin:nodemgt.cert.set_auto_renew",
        "admin:nodemgt.root_cert.list",
        "admin:nodemgt.root_cert.issue",
        "admin:nodemgt.root_cert.delete",
        "admin:nodemgt.root_cert.set_auto_renew",
        "admin:nodemgt.subscription.list",
        "admin:nodemgt.subscription.upsert",
        "admin:nodemgt.subscription.delete",
        "admin:nodemgt.subscription.preview",
        "admin:nodemgt.control.sync",
        "admin:nodemgt.control.status",
        "admin:nodemgt.diag.status",
        "admin:nodemgt.settings.get",
        "admin:nodemgt.settings.set",
        "admin:nodemgt.node.list",
        "admin:nodemgt.node.upsert",
        "admin:nodemgt.template.list",
        "admin:nodemgt.template.upsert",
        "admin:nodemgt.template.delete",
        "admin:nodemgt.template.bind",
        "admin:nodemgt.template.preview",
    ];
    assert_eq!(expected_55.len(), 55);

    let methods_resp = env
        .rpc_admin(&app, &cookie, "rpc.methods", json!({}))
        .await;
    let registered: HashSet<String> = methods_resp["result"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();
    for m in expected_55 {
        assert!(registered.contains(m), "missing RPC method: {m}");
    }

    // Configure an API key and verify deny_api_key methods reject it
    env.state
        .config
        .set(config::API_KEY_KEY, &"test-api-key-s6")
        .unwrap();
    for denied in [
        "admin:nodemgt.inbound.list",
        "admin:nodemgt.outbound.list",
        "admin:nodemgt.cert.list",
        "admin:nodemgt.subscription.list",
        "admin:nodemgt.settings.get",
        "admin:nodemgt.root_cert.list",
    ] {
        let r = env
            .rpc_api_key(&app, "test-api-key-s6", denied, json!({}))
            .await;
        assert!(
            r.get("error").is_some(),
            "API key should be denied on {denied}: {r}"
        );
    }

    // End-to-end RPC CRUD smoke across node/inbound/outbound/route/plan/user/cred/diag/control
    let node = env.create_client("rpc-node", "203.0.113.88").await;
    let node_up = env
        .rpc_admin(
            &app,
            &cookie,
            "admin:nodemgt.node.upsert",
            json!({"node_uuid": node, "dial_stack": "ipv4"}),
        )
        .await;
    assert!(node_up.get("error").is_none(), "node.upsert: {node_up}");

    let out_up = env
        .rpc_admin(
            &app,
            &cookie,
            "admin:nodemgt.outbound.upsert",
            json!({
                "node_uuid": node,
                "core": "xray",
                "name": "socks-out",
                "protocol": "socks",
                "address": "1.2.3.4",
                "dest_port": 1080,
                "username": "u",
                "password": "secret-pw",
                "enabled": true,
            }),
        )
        .await;
    assert!(out_up.get("error").is_none(), "outbound.upsert: {out_up}");
    let out_id = out_up["result"]["id"].as_str().unwrap().to_string();
    // Password is encrypted at rest in SQLite; Admin RPC (deny_api_key) returns plaintext for editing (1:1 Go)
    let raw_out_settings: String = env
        .state
        .db
        .with_conn(|conn| {
            conn.query_row(
                "SELECT settings_json FROM nodemgt_outbounds WHERE id = ?1",
                rusqlite::params![&out_id],
                |r| r.get(0),
            )
        })
        .unwrap();
    assert!(
        !raw_out_settings.contains("secret-pw") && raw_out_settings.contains("enc:v1:"),
        "outbound password must be encrypted at rest in SQLite: {raw_out_settings}"
    );
    let out_list = env
        .rpc_admin(&app, &cookie, "admin:nodemgt.outbound.list", json!({"node_uuid": node}))
        .await;
    assert_eq!(out_list["result"][0]["password"], "secret-pw");

    let route_up = env
        .rpc_admin(
            &app,
            &cookie,
            "admin:nodemgt.route.upsert",
            json!({
                "node_uuid": node,
                "name": "block-ads",
                "priority": 10,
                "outbound_id": out_id,
                "domain": "geosite:category-ads",
                "enabled": true,
            }),
        )
        .await;
    assert!(route_up.get("error").is_none(), "route.upsert: {route_up}");

    let diag = env
        .rpc_admin(&app, &cookie, "admin:nodemgt.diag.status", json!({"node_uuid": node}))
        .await;
    assert!(diag.get("error").is_none(), "diag.status: {diag}");
    let ctrl_status = env
        .rpc_admin(&app, &cookie, "admin:nodemgt.control.status", json!({"node_uuid": node}))
        .await;
    assert!(ctrl_status.get("error").is_none(), "control.status: {ctrl_status}");

    // Verify exec grant helper compiles & works cleanly
    let _grant = env.issue_grant(&app, &cookie, "s6-page").await;
}

// ============================================================================
// 8. MCP: 38 tools (10 nodemgt_*), secret redaction, single-node vs all-nodes lease
// ============================================================================

#[tokio::test]
async fn test_s6_mcp_10_nodemgt_tools_and_lease_boundaries() {
    let env = TestEnvS6::new().await;
    let app = env.router();
    let cookie = env.login_admin(&app).await;
    let node_a = env.create_client("mcp-a", "198.51.100.1").await;
    let node_b = env.create_client("mcp-b", "198.51.100.2").await;

    // Seed an inbound with Reality private key on node_a
    let inb_a = env
        .rpc_admin(
            &app,
            &cookie,
            "admin:nodemgt.inbound.upsert",
            json!({
                "node_uuid": node_a,
                "core": "xray",
                "name": "MCP-A-Inb",
                "protocol": "vless",
                "port": 443,
                "security": "reality",
                "enabled": true,
            }),
        )
        .await;
    assert!(inb_a.get("error").is_none());

    // Enable MCP server before OAuth registration
    let mcp_on = Request::builder()
        .method(Method::POST)
        .uri("/api/admin/mcp/settings")
        .header(header::HOST, "localhost")
        .header(header::ORIGIN, "http://localhost")
        .header(header::COOKIE, format!("session_token={cookie}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "allow_mcp": true,
                "mcp_default_duration_minutes": 30,
                "mcp_max_duration_minutes": 120,
                "mcp_max_concurrency": 4,
            })
            .to_string(),
        ))
        .unwrap();
    let (st_on, _, body_on) = send_req(&app, mcp_on).await;
    assert_eq!(st_on, StatusCode::OK, "enable mcp: {}", String::from_utf8_lossy(&body_on));

    // Single-node lease (only node_a)
    let tok_single = env
        .create_mcp_bearer(&app, &cookie, vec![node_a.clone()])
        .await;
    let mcp_call = |token: String, body: Value| {
        let app_c = app.clone();
        async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::HOST, "127.0.0.1:28777")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            let (st, _, b) = send_req(&app_c, req).await;
            assert_eq!(st, StatusCode::OK, "mcp HTTP {st}: {}", String::from_utf8_lossy(&b));
            serde_json::from_slice::<Value>(&b).unwrap()
        }
    };

    // tools/list returns 38 tools including all 10 nodemgt_* tools
    let list_v = mcp_call(
        tok_single.clone(),
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
    )
    .await;
    let tools = list_v["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 38);
    let tool_names: HashSet<&str> = tools
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    for expected in [
        "nodemgt_overview",
        "nodemgt_inbounds",
        "nodemgt_outbounds",
        "nodemgt_routes",
        "nodemgt_chains",
        "nodemgt_users",
        "nodemgt_plans",
        "nodemgt_subscriptions",
        "nodemgt_certs",
        "nodemgt_sync",
    ] {
        assert!(tool_names.contains(expected), "missing MCP tool: {expected}");
    }

    // nodemgt_inbounds list on authorized node_a succeeds and redacts reality_private_key
    let inbs_ok = mcp_call(
        tok_single.clone(),
        json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "nodemgt_inbounds", "arguments": {"action": "list", "node_uuid": node_a}}
        }),
    )
    .await;
    assert_eq!(inbs_ok["result"]["isError"], false, "inbs_ok={inbs_ok}");
    let sc_str = inbs_ok["result"]["structuredContent"].to_string();
    assert!(sc_str.contains("MCP-A-Inb"));
    assert!(
        sc_str.contains("********"),
        "reality_private_key must be redacted in MCP output: {sc_str}"
    );

    // nodemgt_inbounds on unauthorized node_b fails
    let inbs_deny = mcp_call(
        tok_single.clone(),
        json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "nodemgt_inbounds", "arguments": {"action": "list", "node_uuid": node_b}}
        }),
    )
    .await;
    assert_eq!(inbs_deny["result"]["isError"], true);

    // Global tools (nodemgt_users / nodemgt_plans / nodemgt_subscriptions) rejected on single-node lease
    for global_tool in ["nodemgt_users", "nodemgt_plans", "nodemgt_subscriptions"] {
        let r = mcp_call(
            tok_single.clone(),
            json!({
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {"name": global_tool, "arguments": {"action": "list"}}
            }),
        )
        .await;
        assert_eq!(
            r["result"]["isError"], true,
            "{global_tool} must reject single-node lease: {r}"
        );
    }

    // All-nodes lease (empty node_uuids) succeeds on nodemgt_users, nodemgt_plans, nodemgt_overview
    let tok_all = env.create_mcp_bearer(&app, &cookie, vec![]).await;
    let plan_up = mcp_call(
        tok_all.clone(),
        json!({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {
                "name": "nodemgt_plans",
                "arguments": {"action": "upsert", "name": "MCP-Plan", "traffic_bytes": 5000, "duration_days": 30}
            }
        }),
    )
    .await;
    assert_eq!(plan_up["result"]["isError"], false, "plan_up={plan_up}");

    let user_up = mcp_call(
        tok_all.clone(),
        json!({
            "jsonrpc": "2.0", "id": 6, "method": "tools/call",
            "params": {
                "name": "nodemgt_users",
                "arguments": {"action": "upsert", "username": "mcp-user", "quota_bytes": 5000}
            }
        }),
    )
    .await;
    assert_eq!(user_up["result"]["isError"], false, "user_up={user_up}");

    let ov = mcp_call(
        tok_all.clone(),
        json!({
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": {"name": "nodemgt_overview", "arguments": {}}
        }),
    )
    .await;
    assert_eq!(ov["result"]["isError"], false, "ov={ov}");
    assert_eq!(
        ov["result"]["structuredContent"]["inbounds"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let users_list = mcp_call(
        tok_all.clone(),
        json!({
            "jsonrpc": "2.0", "id": 8, "method": "tools/call",
            "params": {"name": "nodemgt_users", "arguments": {"action": "list"}}
        }),
    )
    .await;
    assert_eq!(users_list["result"]["isError"], false, "users_list={users_list}");
    assert_eq!(
        users_list["result"]["structuredContent"]["users"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

// ============================================================================
// 9. S6 Audit Regressions (P1-1, P1-2, P1-3, P2-1, P2-2)
// ============================================================================

#[tokio::test]
async fn test_s6_audit_p1_p2_regressions() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let env = TestEnvS6::new().await;
    let app = env.router();
    let cookie = env.login_admin(&app).await;
    let st = &env.state.nodemgt_store;
    let ctrl = &env.state.nodemgt_control;
    let node = env.create_client("audit-s6-node", "198.51.100.99").await;

    // --- P1-1: open_need_csr_commands reads all 11 CMD_COLS; renew_due skips open encrypted needCSR and renews other due certs ---
    let expiring_soon = Utc::now() + ChronoDuration::days(10);
    let mut cert_open = Certificate {
        node_uuid: node.clone(),
        domain: "open-csr.example.com".to_string(),
        share_domain: "open-csr.example.com".to_string(),
        source: CERT_SOURCE_ACME.to_string(),
        status: CERT_ISSUED.to_string(),
        auto_renew: true,
        not_after: Some(expiring_soon),
        ..Default::default()
    };
    st.upsert_cert(&mut cert_open).unwrap();

    let mut cert_due = Certificate {
        node_uuid: node.clone(),
        domain: "due-renew.example.com".to_string(),
        share_domain: "due-renew.example.com".to_string(),
        source: CERT_SOURCE_ACME.to_string(),
        status: CERT_ISSUED.to_string(),
        auto_renew: true,
        not_after: Some(expiring_soon),
        ..Default::default()
    };
    st.upsert_cert(&mut cert_due).unwrap();

    // Seed an existing pending encrypted needCSR for cert_open
    let enc_payload = secretcrypt::encrypt(
        &json!({
            "cert_id": cert_open.id,
            "domain": cert_open.domain,
            "test_ca": true,
        })
        .to_string(),
    )
    .unwrap();
    let mut existing_need_csr = ControlCommand {
        node_uuid: node.clone(),
        kind: "needCSR".to_string(),
        payload_json: enc_payload,
        status: CMD_PENDING.to_string(),
        ..Default::default()
    };
    st.enqueue_command(&mut existing_need_csr).unwrap();

    let open_cmds = st
        .open_need_csr_commands()
        .expect("open_need_csr_commands must decode all 11 columns");
    assert_eq!(open_cmds.len(), 1);
    assert_eq!(open_cmds[0].operation_id, existing_need_csr.operation_id);

    ctrl.renew_due(Some(Utc::now()), true)
        .await
        .expect("renew_due must succeed when open needCSR rows exist");
    let after_cmds = st.open_need_csr_commands().unwrap();
    assert_eq!(
        after_cmds.len(),
        2,
        "cert_open skipped (1 existing) + cert_due renewed (1 new)"
    );
    let cert_ids: HashSet<String> = after_cmds
        .iter()
        .filter_map(|c| {
            let plain = secretcrypt::decrypt(&c.payload_json).unwrap_or_else(|_| c.payload_json.clone());
            serde_json::from_str::<Value>(&plain)
                .ok()
                .and_then(|v| v["cert_id"].as_str().map(String::from))
        })
        .collect();
    assert!(cert_ids.contains(&cert_open.id));
    assert!(cert_ids.contains(&cert_due.id));

    // --- P1-2: user.upsert distinguishes absent expires_at vs empty string vs explicit null ---
    let future_rfc3339 = (Utc::now() + ChronoDuration::days(30)).to_rfc3339();
    let u_create = env
        .rpc_admin(
            &app,
            &cookie,
            "admin:nodemgt.user.upsert",
            json!({
                "username": "exp-test",
                "display_name": "Expiry Test",
                "expires_at": future_rfc3339,
            }),
        )
        .await;
    assert!(u_create.get("error").is_none(), "user create: {u_create}");
    let uid = u_create["result"]["id"].as_str().unwrap().to_string();
    let orig_exp = st
        .get_user(&uid)
        .unwrap()
        .expires_at
        .expect("initial expires_at set");

    // Omitting expires_at preserves existing DB value
    let u_keep = env
        .rpc_admin(
            &app,
            &cookie,
            "admin:nodemgt.user.upsert",
            json!({
                "id": uid,
                "username": "exp-test",
                "display_name": "Expiry Keep",
            }),
        )
        .await;
    assert!(u_keep.get("error").is_none(), "user keep: {u_keep}");
    assert_eq!(st.get_user(&uid).unwrap().expires_at, Some(orig_exp));

    // Empty string "" is rejected as invalid expires_at (1:1 Go)
    let u_empty = env
        .rpc_admin(
            &app,
            &cookie,
            "admin:nodemgt.user.upsert",
            json!({
                "id": uid,
                "username": "exp-test",
                "expires_at": "",
            }),
        )
        .await;
    assert!(
        u_empty.get("error").is_some(),
        "empty string expires_at must be rejected: {u_empty}"
    );

    // Explicit JSON null clears expires_at to None
    let u_clear = env
        .rpc_admin(
            &app,
            &cookie,
            "admin:nodemgt.user.upsert",
            json!({
                "id": uid,
                "username": "exp-test",
                "display_name": "Expiry Cleared",
                "expires_at": null,
            }),
        )
        .await;
    assert!(u_clear.get("error").is_none(), "user clear: {u_clear}");
    assert_eq!(
        st.get_user(&uid).unwrap().expires_at,
        None,
        "explicit expires_at: null must clear expiry"
    );

    // --- P2-2: credential.issue with multi-byte UTF-8 secret must not panic ---
    let cred_utf8 = env
        .rpc_admin(
            &app,
            &cookie,
            "admin:nodemgt.credential.issue",
            json!({
                "user_id": uid,
                "kind": "password",
                "secret": "密码测试密钥",
            }),
        )
        .await;
    assert!(cred_utf8.get("error").is_none(), "utf8 credential.issue: {cred_utf8}");
    assert_eq!(cred_utf8["result"]["credential"]["secret_hint"], "密码…密钥");

    // --- P1-3: concurrent singleflight fan-out uses level-triggered watch (no lost wakeups, 1 upstream hit) ---
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&hits);
    let sf_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sf_addr = sf_listener.local_addr().unwrap();
    let sf_srv = tokio::spawn(async move {
        let sf_app = Router::new().route(
            "/sf",
            get(move || {
                let hits = Arc::clone(&hits_c);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    STANDARD.encode(
                        "vless://22222222-2222-2222-2222-222222222222@203.0.113.19:443#SFNode",
                    )
                }
            }),
        );
        let _ = axum::serve(sf_listener, sf_app).await;
    });
    let sf_url = format!("http://{sf_addr}/sf");
    sub::clear_extra_cache();
    sub::set_allow_loopback_for_test(true);
    let mut sf_handles = Vec::new();
    for i in 0..16 {
        let url_i = sf_url.clone();
        sf_handles.push(tokio::spawn(async move {
            let link = UserExtraLink {
                id: format!("sf-{i}"),
                kind: EXTRA_LINK_KIND_SUBSCRIPTION.to_string(),
                value: url_i,
                enabled: true,
                ..Default::default()
            };
            sub::expand_extras(&[link], "", None).await
        }));
    }
    let sf_all = tokio::time::timeout(Duration::from_secs(5), async move {
        let mut results = Vec::with_capacity(sf_handles.len());
        for h in sf_handles {
            results.push(h.await.expect("singleflight task join"));
        }
        results
    })
    .await
    .expect("concurrent singleflight must not deadlock/timeout");
    sub::set_allow_loopback_for_test(false);
    sf_srv.abort();
    assert_eq!(hits.load(Ordering::SeqCst), 1, "singleflight must coalesce 16 callers into 1 upstream fetch");
    for (links, statuses) in sf_all {
        assert_eq!(links.len(), 1);
        assert!(links[0].contains("SFNode"));
        assert!(statuses[0].err.is_empty());
    }

    // --- P2-1: dedicated sub_listen_port binds dual-stack (IPv4 + IPv6 when host supports ::1) ---
    let sub_row = st.ensure_subscription(&uid).unwrap();
    let free_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sub_port = free_l.local_addr().unwrap().port();
    drop(free_l);
    let set_port = env
        .rpc_admin(
            &app,
            &cookie,
            "admin:nodemgt.settings.set",
            json!({
                "sub_path": "/dual-sub",
                "sub_listen_port": sub_port,
            }),
        )
        .await;
    assert!(set_port.get("error").is_none(), "set sub_listen_port: {set_port}");
    env.state.nodemgt_subhttp.start().await.expect("start dual-stack subhttp");
    let http_cli = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let v4_resp = http_cli
        .get(format!("http://127.0.0.1:{sub_port}/dual-sub/{}?target=v2ray", sub_row.token))
        .send()
        .await
        .expect("IPv4 dedicated subhttp GET");
    assert_eq!(v4_resp.status(), reqwest::StatusCode::OK);
    // Probe IPv6 loopback if host supports IPv6 sockets
    if TcpListener::bind("[::1]:0").await.is_ok() {
        let v6_resp = http_cli
            .get(format!("http://[::1]:{sub_port}/dual-sub/{}?target=v2ray", sub_row.token))
            .send()
            .await
            .expect("IPv6 dedicated subhttp GET");
        assert_eq!(v6_resp.status(), reqwest::StatusCode::OK);
    }
    env.state.nodemgt_subhttp.shutdown().await;
}
