use std::io::Write;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use axum::body::Body;
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::Utc;
use http_body_util::BodyExt;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::SigningKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tower::ServiceExt;

use lite_plus_server::cmd::{execute_cli, report_transparent_huge_pages, Cli, Commands};
use lite_plus_server::database::accounts::{
    generate_totp_code_for_counter, hash_legacy_sha256, validate_new_password, AccountError,
};
use lite_plus_server::database::config;
use lite_plus_server::database::dbcore::{self, DbCore};
use lite_plus_server::database::models::normalize_theme_redirect_target;
use lite_plus_server::utils::{instancekey, requestscheme, secretcrypt, secureconfig, themehttp};
use lite_plus_server::web::api_admin::{
    extract_and_validate_theme, is_valid_theme_short, normalize_avatar_png, peek_theme_from_zip,
    spawn_theme_auto_update, update_all_installed_themes, validate_market_theme,
    ThemeMarketTheme, ThemeUpdateAllError,
};
use lite_plus_server::web::install::InstallController;
use lite_plus_server::web::oauth::{
    extract_generic_user_id, extract_github_user_id, extract_oauth_access_token, OAuthManager,
};
use lite_plus_server::web::public_ui::{preview_card_jpeg, valid_theme_id};
use lite_plus_server::web::router::{build_install_router, build_router};
use lite_plus_server::web::state::AppState;

fn env_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

struct TestEnv {
    _env_guard: tokio::sync::MutexGuard<'static, ()>,
    _dir: TempDir,
    state: Arc<AppState>,
    db_path: std::path::PathBuf,
}

impl TestEnv {
    async fn new(create_admin: bool) -> Self {
        Self::new_with_db_name(create_admin, "lite.db").await
    }

    async fn new_with_db_name(create_admin: bool, db_name: &str) -> Self {
        let env_guard = env_lock().lock().await;
        let dir = TempDir::new().expect("tempdir");
        let key_file = dir.path().join("lite-instance.key");
        std::env::set_var("LITE_INSTANCE_KEY_FILE", &key_file);
        instancekey::reload();

        let db_path = dir.path().join(db_name);
        let db = Arc::new(DbCore::open(&db_path, dir.path()).expect("open db"));
        let state = AppState::initialize(db).expect("init app state");
        if create_admin {
            state
                .accounts
                .create_account("admin", "AdminPass123")
                .expect("create admin");
        }
        Self {
            _env_guard: env_guard,
            _dir: dir,
            state,
            db_path,
        }
    }

    fn router(&self) -> axum::Router {
        build_router(Arc::clone(&self.state))
    }
}

async fn send_req(app: &axum::Router, req: Request<Body>) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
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

async fn login_admin(app: &axum::Router, username: &str, password: &str, two_fa: &str) -> (StatusCode, Option<String>, Value) {
    let body = json!({
        "username": username,
        "password": password,
        "2fa_code": two_fa,
    });
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/login")
        .header(header::HOST, "localhost:28777")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let (status, headers, bytes) = send_req(app, req).await;
    let cookie = extract_cookie_value(&headers, "session_token");
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, cookie, parsed)
}

#[tokio::test]
async fn test_crypto_instancekey_secretcrypt_and_secureconfig() {
    let _env_guard = env_lock().lock().await;
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("lite-instance.key");
    std::env::set_var("LITE_INSTANCE_KEY_FILE", &key_path);
    instancekey::reload();

    let key1 = instancekey::load_or_create().unwrap();
    assert_eq!(key1.len(), 32);
    instancekey::reload();
    let key2 = instancekey::load().unwrap();
    assert_eq!(key1, key2);

    let ct = secretcrypt::encrypt("JBSWY3DPEHPK3PXP").unwrap();
    assert!(ct.starts_with(secretcrypt::PREFIX));
    let pt = secretcrypt::decrypt(&ct).unwrap();
    assert_eq!(pt, "JBSWY3DPEHPK3PXP");
    assert!(secretcrypt::decrypt("enc:v1:invalid!!!").is_err());

    let sec_key = dir.path().join("secret.key");
    let sc = secureconfig::encrypt_with_key_path(&sec_key, "my-secret-value").unwrap();
    assert_eq!(
        secureconfig::decrypt_with_key_path(&sec_key, &sc).unwrap(),
        "my-secret-value"
    );
}

#[tokio::test]
async fn test_schema_config_store_and_db_maintenance() {
    let env = TestEnv::new(true).await;

    // Verify core + nodemgt tables exist
    let tables: Vec<String> = env
        .state
        .db
        .with_conn(|conn| {
            let mut st = conn.prepare("SELECT name FROM sqlite_master WHERE type='table'")?;
            let rows = st.query_map([], |r| r.get::<_, String>(0))?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
        .unwrap();
    for required in [
        "configs",
        "users",
        "passkey_credentials",
        "sessions",
        "clients",
        "logs",
        "oidc_providers",
        "theme_configurations",
        "mcp_leases",
        "mcp_tokens",
        "nodemgt_inbounds",
        "client_firewall_intents",
    ] {
        assert!(
            tables.iter().any(|t| t == required),
            "missing table {required}"
        );
    }

    // Config subscriber with panic isolation
    let called = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let called_clone = Arc::clone(&called);
    env.state.config.subscribe(Arc::new(|_| {
        panic!("intentional subscriber panic");
    }));
    env.state.config.subscribe(Arc::new(move |ev| {
        if ev.is_changed(config::SITENAME_KEY) {
            called_clone.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }));
    env.state
        .config
        .set(config::SITENAME_KEY, &"MyCustomSite")
        .unwrap();
    assert!(called.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(
        env.state.config.get_string(config::SITENAME_KEY, ""),
        "MyCustomSite"
    );

    // HTTP listen normalization and marker persistence
    assert_eq!(
        dbcore::normalize_http_listen_addr(":28777").unwrap(),
        "0.0.0.0:28777"
    );
    assert_eq!(
        dbcore::normalize_http_listen_addr("8080").unwrap(),
        "0.0.0.0:8080"
    );
    dbcore::remember_http_listen(&env.state.db.data_dir, "127.0.0.1:29999").unwrap();
    assert_eq!(
        dbcore::resolve_default_http_listen(&env.state.db.data_dir),
        "127.0.0.1:29999"
    );

    // Storage size + VACUUM reclaim
    assert!(env.state.db.storage_size().unwrap() > 0);
    env.state.db.reclaim_space().unwrap();
}

#[tokio::test]
async fn test_accounts_argon2_busy_legacy_upgrade_and_throttling() {
    let env = TestEnv::new(false).await;

    // Password policy
    assert_eq!(
        validate_new_password("short1A"),
        Err(AccountError::PasswordTooShort)
    );
    assert_eq!(
        validate_new_password("alllowercase1"),
        Err(AccountError::PasswordTooWeak)
    );
    assert!(validate_new_password("StrongPass1").is_ok());

    // 1-slot Argon2id concurrency guard
    {
        let _slot = env.state.accounts.try_acquire_argon2().expect("first slot");
        assert!(env.state.accounts.try_acquire_argon2().is_none());
        assert_eq!(
            env.state.accounts.hash_passwd("StrongPass1"),
            Err(AccountError::PasswordBusy)
        );
    }

    // Legacy SHA-256 transparent upgrade on login
    let user = env
        .state
        .accounts
        .create_account("legacy_admin", "TempPass123")
        .unwrap();
    let legacy_hash = hash_legacy_sha256("OldLegacy1");
    env.state
        .db
        .with_conn(|conn| {
            conn.execute(
                "UPDATE users SET passwd = ?1 WHERE uuid = ?2",
                rusqlite::params![legacy_hash, user.uuid],
            )?;
            Ok(())
        })
        .unwrap();
    env.state.accounts.invalidate_user_cache(&user.uuid);

    let uid = env
        .state
        .accounts
        .authenticate_password("legacy_admin", "OldLegacy1", "10.0.0.5")
        .unwrap();
    assert_eq!(uid, user.uuid);
    let upgraded = env.state.accounts.get_user_by_uuid(&user.uuid).unwrap();
    assert!(upgraded.passwd.starts_with("$argon2id$"));

    // Throttling after 5 failures
    for _ in 0..5 {
        let _ = env
            .state
            .accounts
            .authenticate_password("legacy_admin", "WrongPass9", "10.0.0.99");
    }
    assert_eq!(
        env.state
            .accounts
            .authenticate_password("legacy_admin", "OldLegacy1", "10.0.0.99"),
        Err(AccountError::PasswordBusy)
    );
    env.state
        .accounts
        .clear_login_failures("10.0.0.99", "legacy_admin");
    assert!(env
        .state
        .accounts
        .authenticate_password("legacy_admin", "OldLegacy1", "10.0.0.99")
        .is_ok());
}

#[tokio::test]
async fn test_install_wizard_and_completed_lock() {
    let env = TestEnv::new(false).await;
    assert_eq!(env.state.db.user_count().unwrap(), 0);

    let ctrl = InstallController::new(Arc::clone(&env.state));
    ctrl.activate();
    let install_app = build_install_router(Arc::clone(&env.state), Arc::clone(&ctrl));

    // Root redirects to /install
    let (status, headers, _) = send_req(
        &install_app,
        Request::builder().uri("/").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(headers.get(header::LOCATION).unwrap(), "/install");

    // Status is ready & required
    let (status, _, bytes) = send_req(
        &install_app,
        Request::builder()
            .uri("/api/install/status")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["data"]["required"], true);
    assert_eq!(body["data"]["state"], "ready");

    // Weak password rejected
    let metric_db = env._dir.path().join("metrics.db");
    let (status, _, _) = send_req(
        &install_app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/install/complete")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "username": "admin",
                    "password": "weak",
                    "sitename": "MyPanel",
                    "description": "Desc",
                    "metric_dsn": metric_db.to_string_lossy(),
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Valid install completes
    let (status, _, bytes) = send_req(
        &install_app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/install/complete")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "username": "admin",
                    "password": "StrongPassword1",
                    "sitename": "MyPanel",
                    "description": "Panel Desc",
                    "metric_dsn": metric_db.to_string_lossy(),
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let resp: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(resp["status"], "success");
    assert_eq!(env.state.db.user_count().unwrap(), 1);
    assert_eq!(
        env.state.config.get_string(config::SITENAME_KEY, ""),
        "MyPanel"
    );

    // Normal router locks install endpoints with 409 Conflict
    let normal_app = env.router();
    let (status, _, _) = send_req(
        &normal_app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/install/complete")
            .body(Body::from("{}"))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, _, bytes) = send_req(
        &normal_app,
        Request::builder()
            .uri("/api/install/status")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["data"]["state"], "completed");
    assert_eq!(v["data"]["required"], false);
}

#[tokio::test]
async fn test_login_session_touch_2fa_and_anti_replay() {
    let env = TestEnv::new(true).await;
    let app = env.router();

    // Login
    let (status, cookie, _) = login_admin(&app, "admin", "AdminPass123", "").await;
    assert_eq!(status, StatusCode::OK);
    let session = cookie.expect("session cookie");

    // Touch session
    let (status, _, bytes) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/session/touch")
            .header(header::COOKIE, format!("session_token={session}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let touch: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(touch["data"]["ttl_seconds"].as_i64().unwrap() >= 60);

    // Generate 2FA QR PNG
    let (status, headers, png) = send_req(
        &app,
        Request::builder()
            .uri("/api/admin/2fa/generate")
            .header(header::COOKIE, format!("session_token={session}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get(header::CONTENT_TYPE).unwrap(), "image/png");
    assert_eq!(
        headers.get(header::CACHE_CONTROL).unwrap(),
        "no-store, private"
    );
    assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));

    // Read pending secret for test verification
    let secret = env
        .state
        .pending_2fa
        .lock()
        .unwrap()
        .get(&session)
        .unwrap()
        .secret
        .clone();
    let now_counter = Utc::now().timestamp() / 30;
    let code_prev = generate_totp_code_for_counter(&secret, now_counter - 1).unwrap();
    let code_now = generate_totp_code_for_counter(&secret, now_counter).unwrap();
    let code_next = generate_totp_code_for_counter(&secret, now_counter + 1).unwrap();

    // Enable 2FA with previous window code
    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/admin/2fa/enable")
            .header(header::COOKIE, format!("session_token={session}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({"code": code_prev}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Login without 2FA fails with "2FA code is required"
    let (status, _, body) = login_admin(&app, "admin", "AdminPass123", "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["message"], "2FA code is required");

    // Replaying the exact same counter used to enable fails!
    let (status, _, _) = login_admin(&app, "admin", "AdminPass123", &code_prev).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Current counter succeeds
    let (status, session2, _) = login_admin(&app, "admin", "AdminPass123", &code_now).await;
    assert_eq!(status, StatusCode::OK);
    let session2 = session2.expect("session2");

    // Disable 2FA without code fails 401
    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/admin/2fa/disable")
            .header(header::COOKIE, format!("session_token={session2}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Disable 2FA with next counter succeeds
    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/admin/2fa/disable")
            .header(header::COOKIE, format!("session_token={session2}"))
            .header("x-2fa-code", &code_next)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn test_passkey_es256_register_login_and_last_method_protection() {
    let env = TestEnv::new(true).await;
    let app = env.router();
    let (_, cookie, _) = login_admin(&app, "admin", "AdminPass123", "").await;
    let session = cookie.unwrap();

    // 1. Begin registration
    let (status, _, bytes) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/admin/account/passkeys/register/options")
            .header(header::HOST, "localhost:28777")
            .header(header::COOKIE, format!("session_token={session}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "name": "My YubiKey",
                    "method": "password",
                    "password": "AdminPass123",
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let reg_opts: Value = serde_json::from_slice(&bytes).unwrap();
    let ceremony_id = reg_opts["data"]["ceremony_id"].as_str().unwrap().to_string();
    let challenge = reg_opts["data"]["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_string();
    let rp_id = reg_opts["data"]["publicKey"]["rp"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(rp_id, "localhost");

    // 2. Build real P-256 WebAuthn registration credential
    let signing_key = SigningKey::random(&mut rand::thread_rng());
    let verifying_key = signing_key.verifying_key();
    let encoded_pt = verifying_key.to_encoded_point(false);
    let x = encoded_pt.x().unwrap().to_vec();
    let y = encoded_pt.y().unwrap().to_vec();

    // COSE ES256 public key CBOR map
    let cose_map = ciborium::Value::Map(vec![
        (ciborium::Value::Integer(1.into()), ciborium::Value::Integer(2.into())),   // kty: EC2
        (ciborium::Value::Integer(3.into()), ciborium::Value::Integer((-7).into())), // alg: ES256
        (ciborium::Value::Integer((-1).into()), ciborium::Value::Integer(1.into())), // crv: P-256
        (ciborium::Value::Integer((-2).into()), ciborium::Value::Bytes(x)),
        (ciborium::Value::Integer((-3).into()), ciborium::Value::Bytes(y)),
    ]);
    let mut cose_bytes = Vec::new();
    ciborium::into_writer(&cose_map, &mut cose_bytes).unwrap();

    let cred_id = b"test-cred-id-12345678".to_vec();
    let rp_hash = Sha256::digest(rp_id.as_bytes());
    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(&rp_hash);
    auth_data.push(0x45); // UP | UV | AT
    auth_data.extend_from_slice(&1u32.to_be_bytes());
    auth_data.extend_from_slice(&[0u8; 16]); // aaguid
    auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(&cred_id);
    auth_data.extend_from_slice(&cose_bytes);

    let att_obj = ciborium::Value::Map(vec![
        (
            ciborium::Value::Text("fmt".into()),
            ciborium::Value::Text("none".into()),
        ),
        (
            ciborium::Value::Text("authData".into()),
            ciborium::Value::Bytes(auth_data),
        ),
        (
            ciborium::Value::Text("attStmt".into()),
            ciborium::Value::Map(vec![]),
        ),
    ]);
    let mut att_bytes = Vec::new();
    ciborium::into_writer(&att_obj, &mut att_bytes).unwrap();

    let client_data_create = json!({
        "type": "webauthn.create",
        "challenge": challenge,
        "origin": "http://localhost:28777",
    })
    .to_string();

    let (status, _, bytes) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/admin/account/passkeys/register/verify")
            .header(header::HOST, "localhost:28777")
            .header(header::COOKIE, format!("session_token={session}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "ceremony_id": ceremony_id,
                    "credential": {
                        "id": URL_SAFE_NO_PAD.encode(&cred_id),
                        "rawId": URL_SAFE_NO_PAD.encode(&cred_id),
                        "type": "public-key",
                        "response": {
                            "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data_create.as_bytes()),
                            "attestationObject": URL_SAFE_NO_PAD.encode(&att_bytes),
                        }
                    }
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "verify body: {}", String::from_utf8_lossy(&bytes));
    let reg_done: Value = serde_json::from_slice(&bytes).unwrap();
    let pk_id = reg_done["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(reg_done["data"]["name"], "My YubiKey");

    // 3. Passkey discoverable login
    let (status, _, bytes) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/passkeys/login/options")
            .header(header::HOST, "localhost:28777")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let login_opts: Value = serde_json::from_slice(&bytes).unwrap();
    let login_ceremony_id = login_opts["data"]["ceremony_id"]
        .as_str()
        .unwrap()
        .to_string();
    let login_challenge = login_opts["data"]["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_string();

    let client_data_get = json!({
        "type": "webauthn.get",
        "challenge": login_challenge,
        "origin": "http://localhost:28777",
    })
    .to_string();
    let mut get_auth_data = Vec::new();
    get_auth_data.extend_from_slice(&rp_hash);
    get_auth_data.push(0x05); // UP | UV
    get_auth_data.extend_from_slice(&2u32.to_be_bytes());
    let mut signed = get_auth_data.clone();
    signed.extend_from_slice(&Sha256::digest(client_data_get.as_bytes()));
    let sig: p256::ecdsa::DerSignature = signing_key.sign(&signed);

    let (status, headers, bytes) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/passkeys/login/verify")
            .header(header::HOST, "localhost:28777")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "ceremony_id": login_ceremony_id,
                    "credential": {
                        "id": URL_SAFE_NO_PAD.encode(&cred_id),
                        "rawId": URL_SAFE_NO_PAD.encode(&cred_id),
                        "type": "public-key",
                        "response": {
                            "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data_get.as_bytes()),
                            "authenticatorData": URL_SAFE_NO_PAD.encode(&get_auth_data),
                            "signature": URL_SAFE_NO_PAD.encode(sig.as_bytes()),
                        }
                    }
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "login verify: {}", String::from_utf8_lossy(&bytes));
    assert!(extract_cookie_value(&headers, "session_token").is_some());

    // 4. Disable password login (allowed because passkey exists), then deleting last passkey returns 409!
    env.state
        .config
        .set(config::DISABLE_PASSWORD_LOGIN_KEY, &true)
        .unwrap();
    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .method(Method::DELETE)
            .uri(format!("/api/admin/account/passkeys/{pk_id}"))
            .header(header::COOKIE, format!("session_token={session}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn test_jsonrpc_batch_acl_private_site_cors_and_api_key() {
    let env = TestEnv::new(true).await;
    let app = env.router();
    let (_, cookie, _) = login_admin(&app, "admin", "AdminPass123", "").await;
    let session = cookie.unwrap();

    // Batch JSON-RPC as guest
    let batch = json!([
        {"jsonrpc": "2.0", "method": "rpc.ping", "id": 1},
        {"jsonrpc": "2.0", "method": "public:getVersion", "id": 2},
        {"jsonrpc": "2.0", "method": "admin:getSettings", "id": 3}
    ]);
    let (status, _, bytes) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/rpc2")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(batch.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let arr: Vec<Value> = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(arr.len(), 3);
    assert_eq!(arr[0]["result"], "pong");
    assert_eq!(arr[1]["result"]["version"], "0.2.2");
    assert_eq!(arr[2]["error"]["code"], -32041);

    // Enable private site + temp share token
    env.state.config.set(config::PRIVATE_SITE_KEY, &true).unwrap();
    env.state
        .config
        .set(config::TEMPORY_SHARE_TOKEN_KEY, &"share-secret-123")
        .unwrap();
    env.state
        .config
        .set(
            config::TEMPORY_SHARE_TOKEN_EXPIRE_AT_KEY,
            &(Utc::now().timestamp() + 3600),
        )
        .unwrap();

    // Anonymous common:getPublicInfo blocked when private site enabled
    let (status, _, bytes) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/rpc2")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"jsonrpc":"2.0","method":"common:getPublicInfo","id":1}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["code"], -32041);

    // With temp_key cookie, common:getPublicInfo is allowed and public:getPublicSettings marks private_site=false
    let (status, _, bytes) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/rpc2")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, "temp_key=share-secret-123")
            .body(Body::from(
                json!({"jsonrpc":"2.0","method":"public:getPublicSettings","id":1}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["result"]["private_site"], false);

    // CORS blocks unknown Origin
    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .uri("/api/version")
            .header(header::HOST, "panel.example.com")
            .header(header::ORIGIN, "https://evil.example.net")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // API key caller restrictions
    let api_key = "super-secret-api-key-123456";
    env.state.config.set(config::API_KEY_KEY, &api_key).unwrap();
    // API key gets blanked api_key in getSettings
    let (status, _, bytes) = send_req(
        &app,
        Request::builder()
            .uri("/api/admin/settings")
            .header(header::AUTHORIZATION, format!("Bearer {api_key}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let st_json: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(st_json["data"]["api_key"], "");

    // API key blocked on human-session-only setting (custom_head)
    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/admin/settings")
            .header(header::AUTHORIZATION, format!("Bearer {api_key}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({"custom_head": "<script>"}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // API key blocked on 2FA route (403)
    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .uri("/api/admin/2fa/generate")
            .header(header::AUTHORIZATION, format!("Bearer {api_key}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Human admin edits settings + generates audit logs + SSRF github_proxy rejected
    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/admin/settings")
            .header(header::COOKIE, format!("session_token={session}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"github_proxy": "http://127.0.0.1:8080"}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Non-HH:mm traffic_report_time ("8:30") must be rejected per Go traffic_report_test.go
    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/admin/settings")
            .header(header::COOKIE, format!("session_token={session}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({"traffic_report_time": "8:30"}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/admin/settings")
            .header(header::COOKIE, format!("session_token={session}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "sitename": "NewSite",
                    "admin_default_page_size": 50,
                    "traffic_report_time": "08:30",
                    "session_ttl_seconds": 3600
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        env.state
            .config
            .get_string(config::TRAFFIC_REPORT_TIME_KEY, ""),
        "08:30"
    );

    // Audit logs query + facets
    let (status, _, bytes) = send_req(
        &app,
        Request::builder()
            .uri("/api/admin/logs?limit=20&page=1&msg_type=info")
            .header(header::COOKIE, format!("session_token={session}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let logs: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(logs["data"]["total"].as_i64().unwrap() >= 3);
    assert!(!logs["data"]["types"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn test_admin_settings_submodules_db_avatar_favicon_themes_and_ui() {
    let env = TestEnv::new(true).await;
    let app = env.router();
    let (_, cookie, _) = login_admin(&app, "admin", "AdminPass123", "").await;
    let session = cookie.unwrap();

    // XtermJS & Dashboard & OIDC & Database size/vacuum
    for uri in [
        "/api/admin/settings/xtermjs",
        "/api/admin/settings/dashboard",
        "/api/admin/settings/oidc",
        "/api/admin/database/size",
    ] {
        let (status, _, _) = send_req(
            &app,
            Request::builder()
                .uri(uri)
                .header(header::COOKIE, format!("session_token={session}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "failed GET {uri}");
    }

    let (status, _, bytes) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/admin/database/vacuum")
            .header(header::COOKIE, format!("session_token={session}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let vac: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(vac["data"]["main"]["success"], true);

    // Favicon upload -> fetch -> restore
    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .method(Method::PUT)
            .uri("/api/admin/update/favicon")
            .header(header::COOKIE, format!("session_token={session}"))
            .body(Body::from(b"FAKEICO1234".to_vec()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, fav_bytes) = send_req(
        &app,
        Request::builder().uri("/favicon.ico").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fav_bytes, b"FAKEICO1234");

    // Embedded UI & Theme tests
    let (status, _, bytes) = send_req(
        &app,
        Request::builder()
            .uri("/api/admin/theme/list")
            .header(header::COOKIE, format!("session_token={session}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let themes: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(themes["data"][0]["short"], "lite-theme");

    // Cannot delete last theme (409)
    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/admin/theme/delete")
            .header(header::COOKIE, format!("session_token={session}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({"short": "lite-theme"}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Build a valid theme ZIP and extract + switch + delete
    let zip_path = env._dir.path().join("demo-theme.zip");
    {
        let file = std::fs::File::create(&zip_path).unwrap();
        let mut zw = zip::ZipWriter::new(file);
        let opts = zip::write::SimpleFileOptions::default();
        zw.start_file("Lite-theme.json", opts).unwrap();
        zw.write_all(
            br#"{"name":"Demo","short":"demo-theme","version":"1.0.0","author":"Tester","configuration":{"type":"managed","data":[]}}"#,
        )
        .unwrap();
        zw.start_file("dist/index.html", opts).unwrap();
        zw.write_all(b"<html><head><title>Demo</title></head><body>Hi</body></html>")
            .unwrap();
        zw.finish().unwrap();
    }
    let peeked = peek_theme_from_zip(&zip_path).unwrap();
    assert_eq!(peeked.short, "demo-theme");
    extract_and_validate_theme(&env.state, &zip_path).unwrap();

    // Set theme to demo-theme and verify public index renders it
    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .uri("/api/admin/theme/set?theme=demo-theme")
            .header(header::COOKIE, format!("session_token={session}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, html) = send_req(
        &app,
        Request::builder().uri("/").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let html_str = String::from_utf8_lossy(&html);
    assert!(html_str.contains("data-lite-title-sync"));
    assert!(html_str.contains("data-lite-theme-color-sync"));
    assert!(html_str.contains("lite-active-theme-changed"));

    // Admin UI serves embedded Lite-Plus-web with frame-ancestors 'none' & SW cleanup
    let (status, headers, admin_html) = send_req(
        &app,
        Request::builder().uri("/admin").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
    let admin_str = String::from_utf8_lossy(&admin_html);
    assert!(admin_str.contains("Lite-Plus Monitor"));
    assert!(admin_str.contains("data-lite-sw-cleanup"));

    // Legacy /admin/dashboard redirects 302 -> /admin
    let (status, headers, _) = send_req(
        &app,
        Request::builder()
            .uri("/admin/dashboard?foo=1")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(headers.get(header::LOCATION).unwrap(), "/admin?foo=1");

    // Delete demo-theme switches active theme back to lite-theme
    let (status, _, bytes) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/admin/theme/delete")
            .header(header::COOKIE, format!("session_token={session}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({"short": "demo-theme"}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let del_v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(del_v["data"]["theme"], "lite-theme");

    // Manifest endpoint
    let (status, _, bytes) = send_req(
        &app,
        Request::builder()
            .uri("/manifest.json")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let manifest: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(manifest["display"], "standalone");

    // Theme HTTP SSRF check
    assert!(themehttp::normalize_github_proxy("http://127.0.0.1:8080").is_err());
    assert!(themehttp::normalize_github_proxy("http://169.254.169.254").is_err());
    assert_eq!(
        themehttp::normalize_github_proxy("https://ghproxy.example.com/").unwrap(),
        "https://ghproxy.example.com"
    );
}

#[tokio::test]
async fn test_cli_subcommands() {
    let env = TestEnv::new(true).await;
    let db_str = env.db_path.to_string_lossy().to_string();

    // Disable password login & enable 2FA directly
    env.state
        .config
        .set(config::DISABLE_PASSWORD_LOGIN_KEY, &true)
        .unwrap();
    let user = env.state.accounts.first_user().unwrap().unwrap();
    let enc = secretcrypt::encrypt("JBSWY3DPEHPK3PXP").unwrap();
    env.state
        .db
        .with_conn(|conn| {
            conn.execute(
                "UPDATE users SET two_factor = ?1 WHERE uuid = ?2",
                rusqlite::params![enc, user.uuid],
            )?;
            Ok(())
        })
        .unwrap();

    // version --json
    let code = execute_cli(Cli {
        db_type: "sqlite".into(),
        database: db_str.clone(),
        command: Some(Commands::Version { json_output: true }),
    })
    .await;
    assert_eq!(code, 0);

    // permit-login
    let code = execute_cli(Cli {
        db_type: "sqlite".into(),
        database: db_str.clone(),
        command: Some(Commands::PermitLogin),
    })
    .await;
    assert_eq!(code, 0);
    env.state.config.invalidate_cache();
    assert!(!env
        .state
        .config
        .get_bool(config::DISABLE_PASSWORD_LOGIN_KEY, true));

    // disable-2fa
    let code = execute_cli(Cli {
        db_type: "sqlite".into(),
        database: db_str.clone(),
        command: Some(Commands::Disable2fa),
    })
    .await;
    assert_eq!(code, 0);
    env.state.accounts.invalidate_all_auth_cache();
    assert!(env
        .state
        .accounts
        .get_user_by_uuid(&user.uuid)
        .unwrap()
        .two_factor
        .is_empty());

    // chpasswd
    let code = execute_cli(Cli {
        db_type: "sqlite".into(),
        database: db_str,
        command: Some(Commands::Chpasswd {
            password: Some("NewResetPass99".into()),
        }),
    })
    .await;
    assert_eq!(code, 0);
    env.state.accounts.invalidate_all_auth_cache();
    assert!(env
        .state
        .accounts
        .authenticate_password("admin", "NewResetPass99", "127.0.0.1")
        .is_ok());
}

fn build_es256_cose_key() -> (SigningKey, Vec<u8>) {
    let signing_key = SigningKey::random(&mut rand::thread_rng());
    let encoded_pt = signing_key.verifying_key().to_encoded_point(false);
    let x = encoded_pt.x().unwrap().to_vec();
    let y = encoded_pt.y().unwrap().to_vec();
    let cose_map = ciborium::Value::Map(vec![
        (ciborium::Value::Integer(1.into()), ciborium::Value::Integer(2.into())),
        (ciborium::Value::Integer(3.into()), ciborium::Value::Integer((-7).into())),
        (ciborium::Value::Integer((-1).into()), ciborium::Value::Integer(1.into())),
        (ciborium::Value::Integer((-2).into()), ciborium::Value::Bytes(x)),
        (ciborium::Value::Integer((-3).into()), ciborium::Value::Bytes(y)),
    ]);
    let mut cose_bytes = Vec::new();
    ciborium::into_writer(&cose_map, &mut cose_bytes).unwrap();
    (signing_key, cose_bytes)
}

fn build_signed_assertion(
    signing_key: &SigningKey,
    cred_id: &[u8],
    rp_id: &str,
    origin: &str,
    challenge: &str,
    sign_count: u32,
) -> Value {
    let client_data = json!({
        "type": "webauthn.get",
        "challenge": challenge,
        "origin": origin,
    })
    .to_string();
    let rp_hash = Sha256::digest(rp_id.as_bytes());
    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(&rp_hash);
    auth_data.push(0x05); // UP | UV
    auth_data.extend_from_slice(&sign_count.to_be_bytes());
    let mut signed = auth_data.clone();
    signed.extend_from_slice(&Sha256::digest(client_data.as_bytes()));
    let sig: p256::ecdsa::DerSignature = signing_key.sign(&signed);
    json!({
        "id": URL_SAFE_NO_PAD.encode(cred_id),
        "rawId": URL_SAFE_NO_PAD.encode(cred_id),
        "type": "public-key",
        "response": {
            "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data.as_bytes()),
            "authenticatorData": URL_SAFE_NO_PAD.encode(&auth_data),
            "signature": URL_SAFE_NO_PAD.encode(sig.as_bytes()),
        }
    })
}

#[tokio::test]
async fn test_audit_p1_passkey_go_compat_rp_id_sign_count_and_update_user() {
    let env = TestEnv::new(true).await;
    let app = env.router();
    let admin = env.state.accounts.first_user().unwrap().unwrap();
    let (signing_key, cose_bytes) = build_es256_cose_key();
    let cred_id = b"go-webauthn-cred-001".to_vec();
    let aaguid_bytes = [0x11u8; 16];

    // S1-P1-1: Insert exact Go `go-webauthn v0.18.2` `webauthn.Credential` JSON directly into SQLite
    let go_json = json!({
        "id": STANDARD.encode(&cred_id),
        "publicKey": STANDARD.encode(&cose_bytes),
        "attestationType": "none",
        "attestationFormat": "none",
        "transport": ["internal"],
        "flags": {
            "userPresent": true,
            "userVerified": true,
            "backupEligible": true,
            "backupState": true
        },
        "authenticator": {
            "AAGUID": STANDARD.encode(aaguid_bytes),
            "signCount": 5,
            "cloneWarning": false,
            "attachment": "platform"
        },
        "attestation": {
            "publicKeyAlgorithm": -7
        }
    });
    // Also verify legacy PascalCase go-webauthn JSON decodes cleanly
    let legacy_pascal_json = serde_json::to_vec(&json!({
        "ID": STANDARD.encode(&cred_id),
        "PublicKey": STANDARD.encode(&cose_bytes),
        "Flags": {"UserPresent": true, "UserVerified": true},
        "Authenticator": {"AAGUID": STANDARD.encode(aaguid_bytes), "SignCount": 5}
    }))
    .unwrap();
    let decoded_pascal = lite_plus_server::web::passkey::decode_stored_credential(&legacy_pascal_json).unwrap();
    assert_eq!(decoded_pascal.sign_count, 5);
    assert_eq!(decoded_pascal.aaguid, "11111111-1111-1111-1111-111111111111");
    let go_bytes = serde_json::to_vec(&go_json).unwrap();
    let now = dbcore::format_db_time(Utc::now());
    env.state
        .db
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO passkey_credentials (id, user_uuid, name, rp_id, credential_id, credential_data, aa_guid, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                rusqlite::params![
                    "pk-go-1",
                    admin.uuid,
                    "Go Legacy Key",
                    "localhost",
                    URL_SAFE_NO_PAD.encode(&cred_id),
                    go_bytes,
                    "11111111-1111-1111-1111-111111111111",
                    now,
                ],
            )?;
            Ok(())
        })
        .unwrap();

    // 1. Cross-rp_id login assertion must fail (rp_id binding)
    let (status, _, bytes) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/passkeys/login/options")
            .header(header::HOST, "other.example.com")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let other_opts: Value = serde_json::from_slice(&bytes).unwrap();
    let other_cred = build_signed_assertion(
        &signing_key,
        &cred_id,
        "other.example.com",
        "http://other.example.com",
        other_opts["data"]["publicKey"]["challenge"].as_str().unwrap(),
        6,
    );
    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/passkeys/login/verify")
            .header(header::HOST, "other.example.com")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "ceremony_id": other_opts["data"]["ceremony_id"],
                    "credential": other_cred,
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 2. sign_count=0 after stored sign_count=5 must be rejected (WebAuthn L2 §7.2 Step 21)
    let (status, _, bytes) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/passkeys/login/options")
            .header(header::HOST, "localhost:28777")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let zero_opts: Value = serde_json::from_slice(&bytes).unwrap();
    let zero_cred = build_signed_assertion(
        &signing_key,
        &cred_id,
        "localhost",
        "http://localhost:28777",
        zero_opts["data"]["publicKey"]["challenge"].as_str().unwrap(),
        0,
    );
    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/passkeys/login/verify")
            .header(header::HOST, "localhost:28777")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "ceremony_id": zero_opts["data"]["ceremony_id"],
                    "credential": zero_cred,
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 3. Valid login with sign_count=6 succeeds against Go-format row and persists Go-format JSON!
    let (status, _, bytes) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/passkeys/login/options")
            .header(header::HOST, "localhost:28777")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let ok_opts: Value = serde_json::from_slice(&bytes).unwrap();
    let ok_cred = build_signed_assertion(
        &signing_key,
        &cred_id,
        "localhost",
        "http://localhost:28777",
        ok_opts["data"]["publicKey"]["challenge"].as_str().unwrap(),
        6,
    );
    let (status, headers, bytes) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/passkeys/login/verify")
            .header(header::HOST, "localhost:28777")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "ceremony_id": ok_opts["data"]["ceremony_id"],
                    "credential": ok_cred,
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {}", String::from_utf8_lossy(&bytes));
    let session = extract_cookie_value(&headers, "session_token").expect("session cookie");

    // Verify stored credential_data uses Go `go-webauthn v0.18.2` JSON schema with updated signCount=6 and preserved attestation
    let stored_raw: Vec<u8> = env
        .state
        .db
        .with_conn(|conn| {
            conn.query_row(
                "SELECT credential_data FROM passkey_credentials WHERE id = 'pk-go-1'",
                [],
                |r| r.get(0),
            )
        })
        .unwrap();
    let stored_json: Value = serde_json::from_slice(&stored_raw).unwrap();
    assert_eq!(stored_json["id"], STANDARD.encode(&cred_id));
    assert_eq!(stored_json["authenticator"]["signCount"], 6);
    assert_eq!(stored_json["attestation"]["publicKeyAlgorithm"], -7);
    assert_eq!(stored_json["authenticator"]["attachment"], "platform");

    // 4. S1-P2-4: Enable 2FA on admin, then update password via Passkey assertion (no 2fa_code)
    let enc_2fa = secretcrypt::encrypt("JBSWY3DPEHPK3PXP").unwrap();
    env.state
        .db
        .with_conn(|conn| {
            conn.execute(
                "UPDATE users SET two_factor = ?1 WHERE uuid = ?2",
                rusqlite::params![enc_2fa, admin.uuid],
            )?;
            Ok(())
        })
        .unwrap();
    env.state.accounts.invalidate_user_cache(&admin.uuid);

    let (status, _, bytes) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/admin/account/passkeys/confirm/options")
            .header(header::HOST, "localhost:28777")
            .header(header::COOKIE, format!("session_token={session}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let confirm_opts: Value = serde_json::from_slice(&bytes).unwrap();
    let confirm_cred = build_signed_assertion(
        &signing_key,
        &cred_id,
        "localhost",
        "http://localhost:28777",
        confirm_opts["data"]["publicKey"]["challenge"].as_str().unwrap(),
        7,
    );
    let (status, _, bytes) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/api/admin/update/user")
            .header(header::HOST, "localhost:28777")
            .header(header::COOKIE, format!("session_token={session}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "uuid": admin.uuid,
                    "password": "PasskeyUpdated1",
                    "ceremony_id": confirm_opts["data"]["ceremony_id"],
                    "credential": confirm_cred,
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "update_user: {}", String::from_utf8_lossy(&bytes));
    assert!(env
        .state
        .accounts
        .authenticate_password("admin", "PasskeyUpdated1", "127.0.0.1")
        .is_ok());
}

#[tokio::test]
async fn test_audit_p1_github_release_urls_and_oauth_error_rejection() {
    // S1-P1-2: Unreserved RFC 3986 chars (- . _ ~) must NOT be percent-encoded
    assert_eq!(
        themehttp::github_latest_release_url("nuomiiiii", "Lite-theme", ""),
        "https://github.com/nuomiiiii/Lite-theme/releases/latest"
    );
    assert_eq!(
        themehttp::github_releases_atom_url("nuomiiiii", "Lite-theme", ""),
        "https://github.com/nuomiiiii/Lite-theme/releases.atom"
    );
    assert_eq!(
        themehttp::github_expanded_assets_url("nuomiiiii", "Lite-theme", "v1.3.1", ""),
        "https://github.com/nuomiiiii/Lite-theme/releases/expanded_assets/v1.3.1"
    );
    assert_eq!(
        themehttp::escape_path_segment("a b/c"),
        "a%20b%2Fc"
    );

    // S1-P1-3: OAuth token / user ID extraction rejects errors, empty tokens, 0/null IDs
    assert!(extract_oauth_access_token(&json!({"error": "bad_verification_code"}), "github").is_err());
    assert!(extract_oauth_access_token(&json!({"access_token": ""}), "github").is_err());
    assert_eq!(
        extract_oauth_access_token(&json!({"access_token": "tok_123"}), "github").unwrap(),
        "tok_123"
    );
    assert!(extract_github_user_id(&json!({})).is_err());
    assert!(extract_github_user_id(&json!({"id": 0})).is_err());
    assert!(extract_github_user_id(&json!({"id": -5})).is_err());
    assert_eq!(extract_github_user_id(&json!({"id": 42})).unwrap(), "42");
    assert!(extract_generic_user_id(&json!({"sub": null}), "sub").is_err());
    assert!(extract_generic_user_id(&json!({"sub": "  "}), "sub").is_err());
    assert!(extract_generic_user_id(&json!({"sub": {}}), "sub").is_err());
    assert_eq!(extract_generic_user_id(&json!({"sub": "u-99"}), "sub").unwrap(), "u-99");

    // End-to-end Generic OAuth callback against local mock HTTP server verifying non-2xx rejection
    use axum::routing::{get, post};
    let mock_app = axum::Router::new()
        .route("/token-401", post(|| async { (StatusCode::UNAUTHORIZED, r#"{"error":"invalid_client"}"#) }))
        .route("/token-err", post(|| async { (StatusCode::OK, r#"{"error":"bad_code"}"#) }))
        .route("/token-ok", post(|| async { (StatusCode::OK, r#"{"access_token":"valid-tok"}"#) }))
        .route("/user-401", get(|| async { (StatusCode::UNAUTHORIZED, r#"{"message":"Bad credentials"}"#) }))
        .route("/user-null", get(|| async { (StatusCode::OK, r#"{"sub":null}"#) }))
        .route("/user-ok", get(|| async { (StatusCode::OK, r#"{"sub":"uid-777"}"#) }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_app).await;
    });

    let mgr = OAuthManager::new();
    let mut query = std::collections::HashMap::new();
    query.insert("code".to_string(), "test-code".to_string());

    for (tok_path, user_path, should_ok) in [
        ("/token-401", "/user-ok", false),
        ("/token-err", "/user-ok", false),
        ("/token-ok", "/user-401", false),
        ("/token-ok", "/user-null", false),
        ("/token-ok", "/user-ok", true),
    ] {
        let cfg = json!({
            "client_id": "cid",
            "client_secret": "csec",
            "auth_url": format!("http://{addr}/auth"),
            "token_url": format!("http://{addr}{tok_path}"),
            "user_info_url": format!("http://{addr}{user_path}"),
            "user_id_field": "sub"
        })
        .to_string();
        mgr.load_provider("generic", &cfg).unwrap();
        let (_, oauth_state) = mgr
            .get_authorization_url("http://localhost/api/oauth_callback")
            .await;
        let res = mgr
            .on_callback(&oauth_state, &query, "http://localhost/api/oauth_callback")
            .await;
        if should_ok {
            assert_eq!(res.unwrap(), ("generic".to_string(), "uid-777".to_string()));
        } else {
            assert!(res.is_err(), "expected failure for {tok_path} + {user_path}");
        }
    }
    server.abort();
}

#[tokio::test]
async fn test_audit_p1_theme_auto_update_scheduler_and_raii_busy_guard() {
    let env = TestEnv::new(true).await;

    // Replace default theme manifest with no-url manifest so batch update skips cleanly offline
    let manifest_path = env._dir.path().join("theme").join("lite-theme").join("Lite-theme.json");
    std::fs::write(
        &manifest_path,
        br#"{"name":"Lite","short":"lite-theme","version":"1.0.0","author":"Tester","url":""}"#,
    )
    .unwrap();

    // S1-P2-2: RAII busy guard rejects concurrent run and automatically releases on completion
    env.state
        .theme_update_all_busy
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(
        update_all_installed_themes(&env.state).await,
        Err(ThemeUpdateAllError::Busy)
    ));
    env.state
        .theme_update_all_busy
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let summary = update_all_installed_themes(&env.state).await.unwrap();
    assert_eq!(summary.skipped, 1);
    assert!(!env
        .state
        .theme_update_all_busy
        .load(std::sync::atomic::Ordering::SeqCst));

    // S1-P1-4: Background scheduler executes due auto-update, updates last_unix/summary/audit, and stops cleanly
    let mut updates = serde_json::Map::new();
    updates.insert(config::THEME_AUTO_UPDATE_ENABLED_KEY.to_string(), json!(true));
    updates.insert(config::THEME_AUTO_UPDATE_INTERVAL_HOURS_KEY.to_string(), json!(12));
    updates.insert(config::THEME_AUTO_UPDATE_NEXT_UNIX_KEY.to_string(), json!(1));
    env.state.config.set_many(&updates).unwrap();

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let handle = spawn_theme_auto_update(Arc::clone(&env.state), stop_rx);

    let mut ran = false;
    for _ in 0..40 {
        if env
            .state
            .config
            .get_i64_no_write(config::THEME_AUTO_UPDATE_LAST_UNIX_KEY, 0)
            > 0
        {
            ran = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(ran, "theme auto-update scheduler did not run");
    let next_unix = env
        .state
        .config
        .get_i64_no_write(config::THEME_AUTO_UPDATE_NEXT_UNIX_KEY, 0);
    assert!(next_unix > Utc::now().timestamp() + 11 * 3600);
    let has_audit: i64 = env
        .state
        .db
        .with_conn(|conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM logs WHERE message LIKE '%audit.theme_auto_update_run%'",
                [],
                |r| r.get(0),
            )
        })
        .unwrap();
    assert!(has_audit >= 1);

    let _ = stop_tx.send(true);
    tokio::time::timeout(std::time::Duration::from_secs(2), handle)
        .await
        .expect("scheduler shutdown timeout")
        .expect("scheduler join");
}

fn minimal_png_header(width: u32, height: u32) -> Vec<u8> {
    // 8-byte PNG signature + 13-byte IHDR chunk (enough for header-only dimension inspection)
    let mut out = Vec::with_capacity(33);
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    out.extend_from_slice(&13u32.to_be_bytes());
    out.extend_from_slice(b"IHDR");
    out.extend_from_slice(&width.to_be_bytes());
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA
    out.extend_from_slice(&[0, 0, 0, 0]); // dummy CRC (not checked before header dims reject)
    out
}

#[tokio::test]
async fn test_audit_p2_xff_market_image_bomb_config_env_and_theme_id() {
    let env = TestEnv::new(true).await;
    let app = env.router();

    // S1-P2-1: Right-to-left XFF skips trusted forwarders and ignores spoofed left entries
    let peer_local: SocketAddr = "127.0.0.1:45678".parse().unwrap();
    let mut h1 = HeaderMap::new();
    h1.insert("x-forwarded-for", "1.1.1.1, 203.0.113.9, 10.0.0.5".parse().unwrap());
    assert_eq!(requestscheme::client_ip(&h1, Some(peer_local)), "203.0.113.9");

    let mut h2 = HeaderMap::new();
    h2.insert("x-forwarded-for", "1.1.1.1, not-an-ip".parse().unwrap());
    h2.insert("x-real-ip", "198.51.100.42".parse().unwrap());
    assert_eq!(requestscheme::client_ip(&h2, Some(peer_local)), "198.51.100.42");

    let peer_public: SocketAddr = "198.51.100.7:443".parse().unwrap();
    assert_eq!(requestscheme::client_ip(&h1, Some(peer_public)), "198.51.100.7");

    // S1-P2-3: Theme short rejects "default" & market catalog rejects unsafe URLs / mismatched SHA256
    assert!(!is_valid_theme_short("default"));
    assert!(is_valid_theme_short("lite-theme"));
    let base_market = ThemeMarketTheme {
        name: json!("Demo"),
        short: "demo-theme".into(),
        description: json!("desc"),
        version: "1.0.0".into(),
        author: json!("Author"),
        url: "https://github.com/example/demo".into(),
        preview: "https://example.com/preview.png".into(),
        download: "https://example.com/demo.zip".into(),
        sha256: format!("sha256:{}", "a".repeat(64)),
        installable: true,
        source_id: String::new(),
        source_name: String::new(),
    };
    assert!(validate_market_theme(&base_market).is_ok());

    let mut bad_js = base_market.clone();
    bad_js.url = "javascript:alert(1)".into();
    assert!(validate_market_theme(&bad_js).is_err());

    let mut bad_preview = base_market.clone();
    bad_preview.preview = "javascript:alert(1)".into();
    assert!(validate_market_theme(&bad_preview).is_err());

    let mut bad_pair = base_market.clone();
    bad_pair.sha256 = String::new();
    assert!(validate_market_theme(&bad_pair).is_err());

    let mut bad_sha = base_market.clone();
    bad_sha.sha256 = "not-64-hex".into();
    assert!(validate_market_theme(&bad_sha).is_err());

    let mut bad_default = base_market.clone();
    bad_default.short = "default".into();
    assert!(validate_market_theme(&bad_default).is_err());

    // S1-P2-5: Decompression bomb PNG header (30000x30000) rejected pre-decode
    let bomb = minimal_png_header(30_000, 30_000);
    assert!(normalize_avatar_png(&bomb).is_err());
    assert!(preview_card_jpeg(&bomb).is_err());

    // S1-P2-6: ConfigStore::get_settings tolerates float ints and corrupt/null single keys
    env.state
        .db
        .with_conn(|conn| {
            conn.execute(
                "INSERT OR REPLACE INTO configs (key, value) VALUES
                 ('session_ttl_seconds', '86400.0'),
                 ('sitename', 'null'),
                 ('admin_default_page_size', '\"corrupt\"'),
                 ('private_site', '12345')",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    env.state.config.invalidate_cache();
    let settings = env.state.config.get_settings().unwrap();
    assert_eq!(settings.session_ttl_seconds, 86400);
    assert_eq!(settings.sitename, config::DEFAULT_SITENAME);
    assert_eq!(settings.admin_default_page_size, config::ADMIN_DEFAULT_PAGE_SIZE);
    assert!(!settings.private_site);

    // S1-P2-7: lite.env line without '=' does not abort parsing subsequent LISTEN_PORT
    let env_dir = TempDir::new().unwrap();
    std::fs::write(
        env_dir.path().join("lite.env"),
        "# comment\nMALFORMED_LINE_NO_EQUALS\nLISTEN_PORT=29123\n",
    )
    .unwrap();
    assert_eq!(
        dbcore::resolve_default_http_listen(env_dir.path()),
        "0.0.0.0:29123"
    );

    // S1-P2-8: valid_theme_id rejects "." and leading-dot hidden dirs; HTTP /themes/./... returns 404
    assert!(!valid_theme_id("."));
    assert!(!valid_theme_id(".."));
    assert!(!valid_theme_id(".backup-123"));
    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .uri("/themes/./lite-theme/Lite-theme.json")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_audit_p3_thp_crypto_perms_redirect_and_jsonrpc_migrations() {
    // S1-P3-1: Linux THP disable + flag verification
    report_transparent_huge_pages();
    #[cfg(target_os = "linux")]
    {
        assert_eq!(
            lite_plus_server::cmd::transparent_huge_pages_disabled_flag().unwrap(),
            1
        );
    }

    // Use custom main DB name to test S1-P3-4 custom main DB sidecar blocking
    let env = TestEnv::new_with_db_name(true, "custom-main.db").await;
    let app = env.router();
    let (_, cookie, _) = login_admin(&app, "admin", "AdminPass123", "").await;
    let session = cookie.unwrap();

    // S1-P3-2: secretcrypt::encrypt idempotency + 0600 key permissions on Unix
    let ct = secretcrypt::encrypt("top-secret").unwrap();
    assert_eq!(secretcrypt::encrypt(&ct).unwrap(), ct);

    let sec_key = env._dir.path().join("secret.key");
    let _ = secureconfig::encrypt_with_key_path(&sec_key, "hello").unwrap();
    let inst_key = env._dir.path().join("lite-instance.key");
    let encoded_key = instancekey::read_encoded_from(&inst_key).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Relax permissions intentionally before write_encoded_to to verify atomic 0600 enforcement
        std::fs::set_permissions(&inst_key, std::fs::Permissions::from_mode(0o644)).unwrap();
        instancekey::write_encoded_to(&inst_key, &encoded_key).unwrap();
        let sec_mode = std::fs::metadata(&sec_key).unwrap().permissions().mode() & 0o777;
        let inst_mode = std::fs::metadata(&inst_key).unwrap().permissions().mode() & 0o777;
        assert_eq!(sec_mode, 0o600);
        assert_eq!(inst_mode, 0o600);
    }
    #[cfg(not(unix))]
    {
        instancekey::write_encoded_to(&inst_key, &encoded_key).unwrap();
    }

    // S1-P3-3: normalize_theme_redirect_target rejects non-HTTP schemes like javascript:
    assert_eq!(normalize_theme_redirect_target(&json!("javascript:alert(1)")), None);
    assert_eq!(normalize_theme_redirect_target(&json!("data:text/html,hi")), None);
    assert_eq!(normalize_theme_redirect_target(&json!("mailto:test@example.com")), None);
    assert_eq!(normalize_theme_redirect_target(&json!("https://evil.example")), None);
    assert_eq!(
        normalize_theme_redirect_target(&json!("/nodes?tab=1#top")),
        Some("/nodes?tab=1#top".to_string())
    );

    // S1-P3-4 (1): Legacy custom dashboard auto-enables cost_center and resizes summary cards 4 -> 3
    let legacy_dash = json!({
        "preset": "custom",
        "layout_columns": 12,
        "refresh_seconds": 30,
        "chart_refresh_seconds": 60,
        "ranking_limit": 10,
        "timezone": "UTC",
        "modules": [
            {"id": "server_status", "enabled": true, "span": 4},
            {"id": "traffic_summary", "enabled": true, "span": 4},
            {"id": "storage_summary", "enabled": true, "span": 4}
        ]
    });
    env.state
        .config
        .set(config::DASHBOARD_SETTINGS_KEY, &legacy_dash)
        .unwrap();
    let (status, _, bytes) = send_req(
        &app,
        Request::builder()
            .uri("/api/admin/settings/dashboard")
            .header(header::COOKIE, format!("session_token={session}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let dash: Value = serde_json::from_slice(&bytes).unwrap();
    let mods = dash["data"]["modules"].as_array().unwrap();
    let cost = mods.iter().find(|m| m["id"] == "cost_center").unwrap();
    assert_eq!(cost["enabled"], true);
    assert_eq!(cost["span"], 3);
    for id in ["server_status", "traffic_summary", "storage_summary"] {
        let m = mods.iter().find(|m| m["id"] == id).unwrap();
        assert_eq!(m["span"], 3, "expected span 3 for {id}");
    }

    // S1-P3-4 (2): Custom main DB sidecar files (-wal/-shm/-journal/.restore) blocked in metric_db_dsn
    for suffix in ["", "-wal", "-shm", "-journal", ".restore"] {
        let target = format!("{}{suffix}", env.db_path.to_string_lossy());
        let (status, _, _) = send_req(
            &app,
            Request::builder()
                .method(Method::POST)
                .uri("/api/admin/settings")
                .header(header::COOKIE, format!("session_token={session}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "metric_db_driver": "sqlite",
                        "metric_db_dsn": target,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "should block main DB suffix {suffix}");
    }
}
