use std::collections::HashMap;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::{to_bytes, Body};
use axum::extract::{ConnectInfo, Extension, Multipart, Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use image::imageops::FilterType;
use image::{ImageFormat, ImageReader};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use url::Url;

use crate::database::accounts::{validate_new_password, AccountError};
use crate::database::models::{is_localized_text, Theme};
use crate::database::{auditlog, config};
use crate::utils::{log, random, requestscheme, themehttp};
use crate::web::auth::{
    build_cookie_header, get_cookie, redirect_found, respond_error, respond_success,
    respond_success_message, verify_sensitive_2fa_core, verify_sensitive_request, AuthContext,
};
use crate::web::passkey::{
    self, ERR_ASSERTION_MISMATCH, ERR_CONFIRM_NOT_FOUND, ERR_LAST_LOGIN_METHOD, ERR_NO_PASSKEYS,
    ERR_PASSKEY_NAME, ERR_PASSKEY_NOT_FOUND,
};
use crate::web::public_ui::{
    ensure_theme_preview_card, find_theme_manifest_in_dir, is_local_theme_usable,
    preview_card_jpeg, safe_join, theme_manifest_missing_message, theme_manifest_root_name,
    DEFAULT_THEME,
};
use crate::web::state::AppState;

const AVATAR_OUTPUT_SIZE: u32 = 256;
const AVATAR_MAX_UPLOAD_BYTES: usize = 1 << 20;
const AVATAR_MAX_PIXELS: u64 = 16_000_000;
const AVATAR_MAX_PNG_BYTES: usize = 512 << 10;

const MAX_THEME_ARCHIVE_FILES: usize = 10_000;
const MAX_THEME_FILE_SIZE: u64 = 128 << 20;
const MAX_THEME_EXTRACTED_SIZE: u64 = 512 << 20;
const MAX_THEME_MANIFEST_SIZE: usize = 1 << 20;

const DEFAULT_THEME_MARKET_URL: &str =
    "https://raw.githubusercontent.com/komari-monitor/theme-market/main/v1.json";
const MARKET_CACHE_TTL: Duration = Duration::from_secs(600);

#[derive(Debug, Clone)]
pub struct PendingTwoFactor {
    pub secret: String,
    pub expires_at: Instant,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThemeMarketSource {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThemeMarketTheme {
    #[serde(default)]
    pub name: Value,
    #[serde(default)]
    pub short: String,
    #[serde(default)]
    pub description: Value,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub author: Value,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub preview: String,
    #[serde(default)]
    pub download: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub installable: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_name: String,
}

#[derive(Debug, Clone)]
pub struct CachedThemeMarketCatalog {
    pub themes: Vec<ThemeMarketTheme>,
    pub expires_at: Instant,
}

#[derive(Debug, Default)]
pub struct ThemeMarketCache {
    pub items: HashMap<String, CachedThemeMarketCatalog>,
}

// --- 2FA Endpoints ---

fn remember_pending_2fa(state: &AppState, session: &str, secret: &str) {
    if session.is_empty() || secret.is_empty() {
        return;
    }
    let now = Instant::now();
    let mut map = state.pending_2fa.lock().unwrap();
    map.retain(|_, v| v.expires_at > now);
    map.insert(
        session.to_string(),
        PendingTwoFactor {
            secret: secret.to_string(),
            expires_at: now + Duration::from_secs(1800),
        },
    );
}

fn take_pending_2fa(state: &AppState, session: &str) -> String {
    if session.is_empty() {
        return String::new();
    }
    let mut map = state.pending_2fa.lock().unwrap();
    let Some(stored) = map.remove(session) else {
        return String::new();
    };
    if Instant::now() > stored.expires_at {
        return String::new();
    }
    stored.secret
}

pub async fn generate_2fa(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
) -> Response {
    let session = &auth.session_token;
    let user_uuid = auth.user_uuid();
    if session.is_empty() || user_uuid.is_empty() {
        return respond_error(
            StatusCode::UNAUTHORIZED,
            "2FA setup requires an administrator session",
        );
    }
    let user = match state.accounts.get_user_by_uuid(user_uuid) {
        Ok(u) => u,
        Err(_) => return respond_error(StatusCode::INTERNAL_SERVER_ERROR, "Failed to verify account"),
    };
    if !user.two_factor.is_empty() {
        return respond_error(
            StatusCode::CONFLICT,
            "2FA is already enabled; disable it first",
        );
    }
    let (secret, png) = match state.accounts.generate_2fa() {
        Ok(pair) => pair,
        Err(_) => return respond_error(StatusCode::INTERNAL_SERVER_ERROR, "Failed to generate 2FA"),
    };
    remember_pending_2fa(&state, session, &secret);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CACHE_CONTROL, "no-store, private")
        .header(header::CONTENT_TYPE, "image/png")
        .body(Body::from(png))
        .unwrap()
}

pub async fn enable_2fa(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    let user_uuid = auth.user_uuid().to_string();
    let session = auth.session_token.clone();
    if !user_uuid.is_empty() {
        match state.accounts.get_user_by_uuid(&user_uuid) {
            Ok(u) if !u.two_factor.is_empty() => {
                let _ = take_pending_2fa(&state, &session);
                return respond_error(
                    StatusCode::CONFLICT,
                    "2FA is already enabled; disable it first",
                );
            }
            Ok(_) => {}
            Err(_) => {
                return respond_error(StatusCode::INTERNAL_SERVER_ERROR, "Failed to verify account");
            }
        }
    }
    let body = to_bytes(req.into_body(), 4096).await.unwrap_or_default();
    let code = read_two_factor_code(&body);
    let secret = take_pending_2fa(&state, &session);
    if secret.is_empty() || user_uuid.is_empty() || code.is_empty() {
        return respond_error(StatusCode::BAD_REQUEST, "2FA secret or code not provided");
    }
    match state.accounts.enable_2fa(&user_uuid, &secret, &code) {
        Ok(()) => {
            let _ = state.accounts.delete_other_sessions(&user_uuid, &session);
            respond_success(json!("2FA enabled successfully"))
        }
        Err(AccountError::TwoFactorAlreadyEnabled) => respond_error(
            StatusCode::CONFLICT,
            "2FA is already enabled; disable it first",
        ),
        Err(AccountError::TwoFactorInvalid) => {
            remember_pending_2fa(&state, &session, &secret);
            respond_error(StatusCode::BAD_REQUEST, "Invalid 2FA code")
        }
        Err(_) => respond_error(StatusCode::INTERNAL_SERVER_ERROR, "Failed to enable 2FA"),
    }
}

pub async fn disable_2fa(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
) -> Response {
    let user_uuid = auth.user_uuid();
    let session = &auth.session_token;
    if state.accounts.disable_2fa(user_uuid).is_err() {
        return respond_error(StatusCode::INTERNAL_SERVER_ERROR, "Failed to disable 2FA");
    }
    let _ = take_pending_2fa(&state, session);
    let _ = state.accounts.delete_other_sessions(user_uuid, session);
    respond_success(json!(""))
}

fn read_two_factor_code(body: &[u8]) -> String {
    #[derive(Deserialize)]
    struct CodeReq {
        #[serde(default)]
        code: String,
        #[serde(default, rename = "2fa_code")]
        two_fa: String,
        #[serde(default)]
        otp: String,
    }
    let Ok(parsed) = serde_json::from_slice::<CodeReq>(body) else {
        return String::new();
    };
    if !parsed.code.is_empty() {
        parsed.code
    } else if !parsed.two_fa.is_empty() {
        parsed.two_fa
    } else {
        parsed.otp
    }
}

// --- User Update & Favicon ---

#[derive(Deserialize)]
struct UpdateUserRequest {
    #[serde(default)]
    uuid: String,
    username: Option<String>,
    password: Option<String>,
    sso_type: Option<String>,
}

pub async fn update_user(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let headers = req.headers().clone();
    let body = match to_bytes(req.into_body(), 1 << 20).await {
        Ok(b) => b,
        Err(e) => {
            return respond_error(
                StatusCode::BAD_REQUEST,
                &format!("Invalid or missing request body: {e}"),
            );
        }
    };
    let parsed = match serde_json::from_slice::<UpdateUserRequest>(&body) {
        Ok(v) if !v.uuid.is_empty() => v,
        Ok(_) => {
            return respond_error(
                StatusCode::BAD_REQUEST,
                "Invalid or missing request body: uuid is required",
            );
        }
        Err(e) => {
            return respond_error(
                StatusCode::BAD_REQUEST,
                &format!("Invalid or missing request body: {e}"),
            );
        }
    };
    if parsed.password.is_none() && parsed.username.is_none() {
        return respond_error(
            StatusCode::BAD_REQUEST,
            "At least one field (username or password) must be provided",
        );
    }
    if let Some(ref name) = parsed.username {
        if name.len() < 3 {
            return respond_error(
                StatusCode::BAD_REQUEST,
                "Username must be at least 3 characters long",
            );
        }
    }
    if let Some(ref pw) = parsed.password {
        if let Err(err) = validate_new_password(pw) {
            return respond_error(StatusCode::BAD_REQUEST, &err.to_string());
        }
        if let Err(err) = verify_sensitive_request(&state, &auth, &headers, peer, &body) {
            return respond_error(StatusCode::UNAUTHORIZED, &err);
        }
    }

    if let Err(err) = state.accounts.update_user(
        &parsed.uuid,
        parsed.username.as_deref(),
        parsed.password.as_deref(),
        parsed.sso_type.as_deref(),
    ) {
        if err == AccountError::PasswordBusy {
            return respond_error(StatusCode::TOO_MANY_REQUESTS, &err.to_string());
        }
        return respond_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Failed to update user: {err}"),
        );
    }

    auditlog::event(
        &state.db,
        &auth.remote_ip,
        auth.user_uuid(),
        "warn",
        "audit.user_update",
        None,
    );
    respond_success(json!({"uuid": parsed.uuid}))
}

pub async fn upload_favicon(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    let data = match to_bytes(req.into_body(), 5 << 20).await {
        Ok(b) => b,
        Err(_) => {
            return respond_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "File too large. Maximum size is 5MB",
            );
        }
    };
    let target = state.db.data_dir.join("favicon.ico");
    if let Err(e) = fs::write(&target, &data) {
        return respond_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Failed to save favicon: {e}"),
        );
    }
    auditlog::event(
        &state.db,
        &auth.remote_ip,
        auth.user_uuid(),
        "info",
        "audit.favicon_upload",
        None,
    );
    respond_success(Value::Null)
}

pub async fn delete_favicon(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
) -> Response {
    let target = state.db.data_dir.join("favicon.ico");
    if let Err(e) = fs::remove_file(&target) {
        if e.kind() != std::io::ErrorKind::NotFound {
            return respond_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to delete favicon: {e}"),
            );
        }
    }
    auditlog::event(
        &state.db,
        &auth.remote_ip,
        auth.user_uuid(),
        "info",
        "audit.favicon_restore",
        None,
    );
    respond_success(Value::Null)
}

// --- Account Avatar ---

fn valid_avatar_version(v: &str) -> bool {
    (1..=64).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn avatar_path(data_dir: &Path, user_uuid: &str, version: &str) -> PathBuf {
    data_dir
        .join("avatars")
        .join(user_uuid)
        .join(format!("{version}.png"))
}

pub fn avatar_url(version: &str) -> String {
    if version.trim().is_empty() {
        String::new()
    } else {
        format!("/api/admin/account/avatar/{version}")
    }
}

pub async fn upload_account_avatar(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    mut multipart: Multipart,
) -> Response {
    let uuid_str = auth.user_uuid();
    if uuid_str.is_empty() {
        return respond_error(StatusCode::UNAUTHORIZED, "Unauthorized.");
    }
    let mut file_bytes: Option<Vec<u8>> = None;
    while let Ok(Some(field)) = multipart.next_field().await {
        if field.name() == Some("file") {
            match field.bytes().await {
                Ok(b) => {
                    if b.len() > AVATAR_MAX_UPLOAD_BYTES {
                        return respond_error(StatusCode::BAD_REQUEST, "Avatar file too large");
                    }
                    file_bytes = Some(b.to_vec());
                    break;
                }
                Err(_) => return respond_error(StatusCode::BAD_REQUEST, "Failed to read avatar"),
            }
        }
    }
    let Some(data) = file_bytes else {
        return respond_error(StatusCode::BAD_REQUEST, "Avatar file is required");
    };
    let png_bytes = match normalize_avatar_png(&data) {
        Ok(b) => b,
        Err(msg) => return respond_error(StatusCode::BAD_REQUEST, &msg),
    };
    let user = match state.accounts.get_user_by_uuid(uuid_str) {
        Ok(u) => u,
        Err(_) => return respond_error(StatusCode::INTERNAL_SERVER_ERROR, "Failed to load account"),
    };
    let version = uuid::Uuid::new_v4().simple().to_string();
    let dir = state.db.data_dir.join("avatars").join(uuid_str);
    if fs::create_dir_all(&dir).is_err() {
        return respond_error(StatusCode::INTERNAL_SERVER_ERROR, "Failed to store avatar");
    }
    let tmp_path = dir.join(format!("{version}.png.tmp"));
    let final_path = dir.join(format!("{version}.png"));
    if fs::write(&tmp_path, &png_bytes).is_err() || fs::rename(&tmp_path, &final_path).is_err() {
        let _ = fs::remove_file(&tmp_path);
        return respond_error(StatusCode::INTERNAL_SERVER_ERROR, "Failed to store avatar");
    }
    let previous = user.avatar_version;
    if state.accounts.update_avatar_version(uuid_str, &version).is_err() {
        let _ = fs::remove_file(&final_path);
        return respond_error(StatusCode::INTERNAL_SERVER_ERROR, "Failed to save avatar");
    }
    if !previous.is_empty() && previous != version {
        let _ = fs::remove_file(avatar_path(&state.db.data_dir, uuid_str, &previous));
    }
    auditlog::event(
        &state.db,
        &auth.remote_ip,
        uuid_str,
        "info",
        "audit.avatar_update",
        None,
    );
    respond_success(json!({"avatar_url": avatar_url(&version)}))
}

pub async fn get_account_avatar(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    AxumPath(version): AxumPath<String>,
) -> Response {
    let uuid_str = auth.user_uuid();
    if uuid_str.is_empty() || !valid_avatar_version(&version) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Ok(user) = state.accounts.get_user_by_uuid(uuid_str) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if user.avatar_version != version {
        return StatusCode::NOT_FOUND.into_response();
    }
    let path = avatar_path(&state.db.data_dir, uuid_str, &version);
    let Ok(bytes) = fs::read(&path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "image/png")
        .header(header::CACHE_CONTROL, "private, max-age=3600")
        .body(Body::from(bytes))
        .unwrap()
}

pub async fn delete_account_avatar(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
) -> Response {
    let uuid_str = auth.user_uuid();
    if uuid_str.is_empty() {
        return respond_error(StatusCode::UNAUTHORIZED, "Unauthorized.");
    }
    let user = match state.accounts.get_user_by_uuid(uuid_str) {
        Ok(u) => u,
        Err(_) => return respond_error(StatusCode::INTERNAL_SERVER_ERROR, "Failed to load account"),
    };
    if state.accounts.update_avatar_version(uuid_str, "").is_err() {
        return respond_error(StatusCode::INTERNAL_SERVER_ERROR, "Failed to reset avatar");
    }
    if !user.avatar_version.is_empty() {
        let _ = fs::remove_file(avatar_path(&state.db.data_dir, uuid_str, &user.avatar_version));
    }
    auditlog::event(
        &state.db,
        &auth.remote_ip,
        uuid_str,
        "info",
        "audit.avatar_remove",
        None,
    );
    respond_success(json!({"avatar_url": ""}))
}

pub fn normalize_avatar_png(data: &[u8]) -> Result<Vec<u8>, String> {
    let (w, h) = ImageReader::new(Cursor::new(data))
        .with_guessed_format()
        .map_err(|_| "invalid avatar image".to_string())?
        .into_dimensions()
        .map_err(|_| "invalid avatar image".to_string())?;
    if w == 0 || h == 0 || (w as u64) * (h as u64) > AVATAR_MAX_PIXELS {
        return Err("invalid avatar image".to_string());
    }
    let img = ImageReader::new(Cursor::new(data))
        .with_guessed_format()
        .map_err(|_| "invalid avatar image".to_string())?
        .decode()
        .map_err(|_| "invalid avatar image".to_string())?;
    let resized = img.resize_exact(AVATAR_OUTPUT_SIZE, AVATAR_OUTPUT_SIZE, FilterType::Nearest);
    let mut buf = Cursor::new(Vec::new());
    resized
        .write_to(&mut buf, ImageFormat::Png)
        .map_err(|_| "invalid avatar image".to_string())?;
    let bytes = buf.into_inner();
    if bytes.len() > AVATAR_MAX_PNG_BYTES {
        return Err("invalid avatar image".to_string());
    }
    Ok(bytes)
}

// --- Passkey Management Endpoints ---

pub async fn list_passkeys(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
) -> Response {
    let uuid_str = auth.user_uuid();
    if uuid_str.is_empty() {
        return respond_error(StatusCode::UNAUTHORIZED, "Unauthorized.");
    }
    match passkey::summaries(&state.db, uuid_str) {
        Ok(items) => respond_success(json!(items)),
        Err(_) => respond_error(StatusCode::INTERNAL_SERVER_ERROR, "Failed to list passkeys"),
    }
}

pub async fn passkey_confirm_options(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    let uuid_str = auth.user_uuid();
    if uuid_str.is_empty() {
        return respond_error(StatusCode::UNAUTHORIZED, "Unauthorized.");
    }
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    match state
        .passkey
        .begin_user_assertion(&state.db, &state.config, req.headers(), peer, uuid_str)
    {
        Ok((ceremony_id, public_key)) => respond_success(json!({
            "ceremony_id": ceremony_id,
            "publicKey": public_key,
        })),
        Err(e) if e == ERR_NO_PASSKEYS => respond_error(StatusCode::BAD_REQUEST, &e),
        Err(_) => respond_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to start passkey confirmation",
        ),
    }
}

#[derive(Deserialize)]
struct PasskeyRegisterOptionsReq {
    #[serde(default)]
    name: String,
    #[serde(default)]
    password: String,
    #[serde(default, rename = "2fa_code")]
    two_fa: String,
    #[serde(default)]
    method: String,
    #[serde(default)]
    prefer: String,
    #[serde(default)]
    ceremony_id: String,
    #[serde(default)]
    credential: Value,
}

pub async fn passkey_register_options(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    let uuid_str = auth.user_uuid().to_string();
    if uuid_str.is_empty() {
        return respond_error(StatusCode::UNAUTHORIZED, "Unauthorized.");
    }
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let headers = req.headers().clone();
    let body = match to_bytes(req.into_body(), 1 << 20).await {
        Ok(b) => b,
        Err(_) => return respond_error(StatusCode::BAD_REQUEST, "Invalid request body"),
    };
    let mut parsed: PasskeyRegisterOptionsReq = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return respond_error(StatusCode::BAD_REQUEST, "Invalid request body"),
    };
    parsed.name = parsed.name.trim().to_string();
    if parsed.name.is_empty() {
        return respond_error(StatusCode::BAD_REQUEST, "Passkey name is required");
    }

    let mut clear_sso_cookie = false;
    let auth_res: Result<(), (StatusCode, String)> = match parsed.method.trim().to_ascii_lowercase().as_str() {
        "" | "password" => {
            if let Err(err) = state
                .accounts
                .verify_password_for_uuid(&uuid_str, &parsed.password)
            {
                if err == AccountError::PasswordBusy {
                    Err((StatusCode::TOO_MANY_REQUESTS, err.to_string()))
                } else {
                    Err((StatusCode::UNAUTHORIZED, "Invalid credentials".to_string()))
                }
            } else {
                let code = if !parsed.two_fa.is_empty() {
                    parsed.two_fa.clone()
                } else {
                    crate::web::auth::extract_2fa_code_from_headers_and_body(&headers, &body)
                };
                verify_sensitive_2fa_core(&state, &uuid_str, &code, auth.is_api_key())
                    .map_err(|e| (StatusCode::UNAUTHORIZED, e))
            }
        }
        "passkey" => match state.passkey.finish_user_assertion(
            &state.db,
            &state.accounts,
            &state.config,
            &headers,
            peer,
            &uuid_str,
            &parsed.ceremony_id,
            &parsed.credential,
        ) {
            Ok(()) => Ok(()),
            Err(e) if e == ERR_NO_PASSKEYS => Err((StatusCode::BAD_REQUEST, e)),
            Err(e) if e == ERR_CONFIRM_NOT_FOUND || e == ERR_ASSERTION_MISMATCH => {
                Err((StatusCode::UNAUTHORIZED, e))
            }
            Err(_) => Err((StatusCode::UNAUTHORIZED, "Invalid credentials".to_string())),
        },
        "sso" => {
            clear_sso_cookie = true;
            let token = get_cookie(&headers, "passkey_confirm_ok").unwrap_or_default();
            if token.is_empty() {
                Err((
                    StatusCode::UNAUTHORIZED,
                    "SSO confirmation expired".to_string(),
                ))
            } else {
                match state.passkey.take_confirm_grant(&token) {
                    Ok(grant) if grant.user_uuid == uuid_str => Ok(()),
                    _ => Err((
                        StatusCode::UNAUTHORIZED,
                        "SSO confirmation expired".to_string(),
                    )),
                }
            }
        }
        _ => Err((
            StatusCode::BAD_REQUEST,
            "invalid passkey confirmation method".to_string(),
        )),
    };

    if let Err((status, msg)) = auth_res {
        let mut resp = respond_error(status, &msg);
        if clear_sso_cookie {
            resp.headers_mut().append(
                header::SET_COOKIE,
                build_cookie_header("passkey_confirm_ok", "", -1, false, true, false),
            );
        }
        return resp;
    }

    let mut resp = match state.passkey.begin_registration(
        &state.db,
        &state.accounts,
        &state.config,
        &headers,
        peer,
        &uuid_str,
        &parsed.name,
        &parsed.prefer,
    ) {
        Ok((ceremony_id, public_key)) => respond_success(json!({
            "ceremony_id": ceremony_id,
            "publicKey": public_key,
        })),
        Err(e) => respond_error(StatusCode::BAD_REQUEST, &e),
    };
    if clear_sso_cookie {
        resp.headers_mut().append(
            header::SET_COOKIE,
            build_cookie_header("passkey_confirm_ok", "", -1, false, true, false),
        );
    }
    resp
}

#[derive(Deserialize)]
struct PasskeyRegisterVerifyReq {
    #[serde(default)]
    ceremony_id: String,
    #[serde(default)]
    credential: Value,
}

pub async fn passkey_register_verify(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    let uuid_str = auth.user_uuid().to_string();
    if uuid_str.is_empty() {
        return respond_error(StatusCode::UNAUTHORIZED, "Unauthorized.");
    }
    let ua = auth.user_agent.clone();
    let ip = auth.remote_ip.clone();
    let body = match to_bytes(req.into_body(), 1 << 20).await {
        Ok(b) => b,
        Err(_) => return respond_error(StatusCode::BAD_REQUEST, "Invalid request body"),
    };
    let parsed = match serde_json::from_slice::<PasskeyRegisterVerifyReq>(&body) {
        Ok(v) if !v.ceremony_id.is_empty() && !v.credential.is_null() => v,
        _ => return respond_error(StatusCode::BAD_REQUEST, "Invalid request body"),
    };

    match state.passkey.finish_registration(
        &state.db,
        &uuid_str,
        &parsed.ceremony_id,
        &parsed.credential,
        &ua,
    ) {
        Ok(summary) => {
            auditlog::event_pairs(
                &state.db,
                &ip,
                &uuid_str,
                "info",
                "audit.passkey_add",
                &[("name", &summary.name)],
            );
            respond_success(json!(summary))
        }
        Err(e) if e == passkey::ERR_CEREMONY_NOT_FOUND => {
            respond_error(StatusCode::BAD_REQUEST, "Passkey registration expired")
        }
        Err(e) if e.contains("does not belong") => respond_error(StatusCode::FORBIDDEN, &e),
        Err(e) => respond_error(StatusCode::BAD_REQUEST, &e),
    }
}

pub async fn rename_passkey(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    AxumPath(id): AxumPath<String>,
    req: Request<Body>,
) -> Response {
    let uuid_str = auth.user_uuid();
    if uuid_str.is_empty() {
        return respond_error(StatusCode::UNAUTHORIZED, "Unauthorized.");
    }
    let body = match to_bytes(req.into_body(), 64 << 10).await {
        Ok(b) => b,
        Err(_) => return respond_error(StatusCode::BAD_REQUEST, "Invalid request body"),
    };
    #[derive(Deserialize)]
    struct RenameReq {
        #[serde(default)]
        name: String,
    }
    let parsed: RenameReq = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return respond_error(StatusCode::BAD_REQUEST, "Invalid request body"),
    };
    match passkey::rename_credential(&state.db, uuid_str, &id, &parsed.name) {
        Ok(()) => respond_success(Value::Null),
        Err(e) if e == ERR_PASSKEY_NAME => respond_error(StatusCode::BAD_REQUEST, &e),
        Err(e) if e == ERR_PASSKEY_NOT_FOUND => respond_error(StatusCode::NOT_FOUND, &e),
        Err(_) => respond_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to rename passkey",
        ),
    }
}

pub async fn delete_passkey(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let uuid_str = auth.user_uuid();
    if uuid_str.is_empty() {
        return respond_error(StatusCode::UNAUTHORIZED, "Unauthorized.");
    }
    match passkey::delete_credential(&state.db, &state.accounts, &state.config, uuid_str, &id) {
        Ok(()) => {
            auditlog::event(
                &state.db,
                &auth.remote_ip,
                uuid_str,
                "warn",
                "audit.passkey_remove",
                None,
            );
            respond_success(Value::Null)
        }
        Err(e) if e == ERR_LAST_LOGIN_METHOD => respond_error(StatusCode::CONFLICT, &e),
        Err(e) if e == ERR_PASSKEY_NOT_FOUND => respond_error(StatusCode::NOT_FOUND, &e),
        Err(_) => respond_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to delete passkey",
        ),
    }
}

// --- OAuth2 Bind / Confirm / Unbind ---

fn is_cross_site(headers: &HeaderMap) -> bool {
    headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().eq_ignore_ascii_case("cross-site"))
        .unwrap_or(false)
}

pub async fn binding_external_account(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    let headers = req.headers();
    if is_cross_site(headers) {
        return respond_error(StatusCode::FORBIDDEN, "Cross-site navigation is not allowed");
    }
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let user = match state.accounts.get_user_by_session(&auth.session_token) {
        Ok(u) => u,
        Err(e) => {
            return respond_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("No user found: {e}"),
            );
        }
    };
    let secure = requestscheme::is_https(headers, peer, false);
    let mut resp = redirect_found("/api/oauth");
    resp.headers_mut().append(
        header::SET_COOKIE,
        build_cookie_header("binding_external_account", &user.uuid, 3600, secure, true, false),
    );
    resp
}

pub async fn confirm_passkey_external_account(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    let headers = req.headers();
    if is_cross_site(headers) {
        return respond_error(StatusCode::FORBIDDEN, "Cross-site navigation is not allowed");
    }
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let user = match state.accounts.get_user_by_session(&auth.session_token) {
        Ok(u) => u,
        Err(e) => {
            return respond_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("No user found: {e}"),
            );
        }
    };
    if user.sso_id.is_empty() {
        return respond_error(StatusCode::BAD_REQUEST, "No bound SSO account");
    }
    let secure = requestscheme::is_https(headers, peer, false);
    let mut resp = redirect_found("/api/oauth");
    resp.headers_mut().append(
        header::SET_COOKIE,
        build_cookie_header("passkey_confirm_account", &user.uuid, 3600, secure, true, false),
    );
    resp
}

pub async fn unbind_external_account(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
) -> Response {
    let user = match state.accounts.get_user_by_session(&auth.session_token) {
        Ok(u) => u,
        Err(e) => {
            return respond_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("No user found: {e}"),
            );
        }
    };
    let mut avail = match passkey::current_sign_in_availability(
        &state.db,
        &state.accounts,
        &state.config,
        &user.uuid,
    ) {
        Ok(a) => a,
        Err(e) => {
            return respond_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to read sign-in methods: {e}"),
            );
        }
    };
    avail.sso_bound = false;
    if avail.remaining() == 0 {
        return respond_error(StatusCode::CONFLICT, ERR_LAST_LOGIN_METHOD);
    }
    if let Err(e) = state.accounts.unbind_external_account(&user.uuid) {
        return respond_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Failed to unbind external account: {e}"),
        );
    }
    respond_success(Value::Null)
}

// --- Theme Management ---

pub fn is_valid_theme_short(short: &str) -> bool {
    !short.is_empty()
        && short != "default"
        && short
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn load_theme_config(path: &Path) -> Result<Theme, String> {
    let raw = fs::read(path).map_err(|e| e.to_string())?;
    serde_json::from_slice(&raw).map_err(|e| e.to_string())
}

pub fn installed_themes(data_dir: &Path) -> Result<Vec<Theme>, String> {
    let themes_dir = data_dir.join("theme");
    let entries = match fs::read_dir(&themes_dir) {
        Ok(e) => e,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err.to_string()),
    };
    let mut themes = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !entry.path().is_dir()
            || name.starts_with('.')
            || !is_local_theme_usable(data_dir, &name)
        {
            continue;
        }
        let Some(manifest_path) = find_theme_manifest_in_dir(&entry.path()) else {
            continue;
        };
        if let Ok(theme) = load_theme_config(&manifest_path) {
            if theme.short == name && is_valid_theme_short(&theme.short) {
                themes.push(theme);
            }
        }
    }
    themes.sort_by(|a, b| {
        let pa = if a.short == DEFAULT_THEME { 0 } else { 1 };
        let pb = if b.short == DEFAULT_THEME { 0 } else { 1 };
        pa.cmp(&pb).then_with(|| a.short.cmp(&b.short))
    });
    Ok(themes)
}

pub async fn list_themes(State(state): State<Arc<AppState>>) -> Response {
    match installed_themes(&state.db.data_dir) {
        Ok(themes) => respond_success(json!(themes)),
        Err(e) => respond_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("读取主题目录失败: {e}"),
        ),
    }
}

pub async fn delete_theme(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
) -> Response {
    #[derive(Deserialize)]
    struct DelReq {
        #[serde(default)]
        short: String,
    }
    let body = match to_bytes(req.into_body(), 64 << 10).await {
        Ok(b) => b,
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, &format!("参数错误: {e}")),
    };
    let parsed = match serde_json::from_slice::<DelReq>(&body) {
        Ok(v) if !v.short.is_empty() => v,
        Ok(_) => return respond_error(StatusCode::BAD_REQUEST, "参数错误: short is required"),
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, &format!("参数错误: {e}")),
    };
    if !is_valid_theme_short(&parsed.short) {
        return respond_error(StatusCode::BAD_REQUEST, "无效的主题名称");
    }

    let _guard = state.theme_mutation_mu.lock().unwrap();
    let themes = match installed_themes(&state.db.data_dir) {
        Ok(t) => t,
        Err(e) => {
            return respond_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("读取主题目录失败: {e}"),
            );
        }
    };
    let found = themes.iter().any(|t| t.short == parsed.short);
    if !found {
        return respond_error(StatusCode::NOT_FOUND, "主题不存在");
    }
    let fallback = themes
        .iter()
        .find(|t| t.short != parsed.short)
        .map(|t| t.short.clone())
        .unwrap_or_default();
    if fallback.is_empty() {
        return respond_error(StatusCode::CONFLICT, "至少需要保留一个可用主题");
    }

    let current = state.config.get_string(config::THEME_KEY, DEFAULT_THEME);
    let theme_dir = state.db.data_dir.join("theme").join(&parsed.short);
    let tombstone = state.db.data_dir.join("theme").join(format!(
        ".deleted-{}-{}",
        parsed.short,
        uuid::Uuid::new_v4().simple()
    ));
    if let Err(e) = fs::rename(&theme_dir, &tombstone) {
        return respond_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("删除主题失败: move theme to tombstone: {e}"),
        );
    }

    let db_res = state.db.with_conn_mut(|conn| {
        let tx = conn.transaction()?;
        if current == parsed.short {
            let val = serde_json::to_string(&fallback).unwrap_or_else(|_| "\"lite-theme\"".into());
            tx.execute(
                "INSERT INTO configs (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![config::THEME_KEY, val],
            )?;
        }
        tx.execute(
            "DELETE FROM theme_configurations WHERE short = ?1",
            params![parsed.short],
        )?;
        tx.commit()
    });
    if let Err(e) = db_res {
        let _ = fs::rename(&tombstone, &theme_dir);
        return respond_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("删除主题失败: {e}"),
        );
    }
    if current == parsed.short {
        let _ = state.config.set(config::THEME_KEY, &fallback);
    }
    let _ = fs::remove_dir_all(&tombstone);
    respond_success_message("主题删除成功", json!({"theme": fallback}))
}

pub async fn set_theme(
    State(state): State<Arc<AppState>>,
    Query(query): Query<HashMap<String, String>>,
    req: Request<Body>,
) -> Response {
    if is_cross_site(req.headers()) {
        return respond_error(StatusCode::FORBIDDEN, "Cross-site request is not allowed");
    }
    let theme_name = query.get("theme").map(String::as_str).unwrap_or("");
    if theme_name.is_empty() {
        return respond_error(StatusCode::BAD_REQUEST, "主题名称不能为空");
    }
    if !is_valid_theme_short(theme_name) {
        return respond_error(StatusCode::BAD_REQUEST, "无效的主题名称");
    }
    let _guard = state.theme_mutation_mu.lock().unwrap();
    if !is_local_theme_usable(&state.db.data_dir, theme_name) {
        return respond_error(StatusCode::NOT_FOUND, "主题不存在或不可用");
    }
    if let Err(e) = state.config.set(config::THEME_KEY, &theme_name) {
        return respond_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("更新主题设置失败: {e}"),
        );
    }
    respond_success_message("主题设置成功", json!({"theme": theme_name}))
}

pub fn is_github_repo_url(raw: &str) -> Option<(String, String)> {
    if !raw.to_ascii_lowercase().contains("github.com") {
        return None;
    }
    let parsed = Url::parse(raw).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    if host != "github.com" && host != "www.github.com" {
        return None;
    }
    let parts: Vec<&str> = parsed
        .path()
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() < 2 {
        return None;
    }
    let owner = parts[0].to_string();
    let repo = parts[1].strip_suffix(".git").unwrap_or(parts[1]).to_string();
    if owner.is_empty() || repo.is_empty() {
        None
    } else {
        Some((owner, repo))
    }
}

fn github_proxy_value(state: &AppState) -> String {
    state
        .config
        .get_string_no_write(config::GITHUB_PROXY_KEY, "")
}

async fn download_theme_archive(state: &AppState, raw_url: &str) -> Result<PathBuf, String> {
    let proxy = github_proxy_value(state);
    let target = themehttp::rewrite_github_url(raw_url, &proxy);
    let (path, _) = themehttp::download_file(&target, themehttp::MAX_ARCHIVE, "lite-theme")
        .await
        .map_err(|e| e.to_string())?;
    Ok(path)
}

pub fn peek_theme_from_zip(zip_path: &Path) -> Result<Theme, String> {
    let file = fs::File::open(zip_path).map_err(|e| format!("无法打开ZIP文件: {e}"))?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| format!("无法打开ZIP文件: {e}"))?;
    validate_zip_archive(&mut archive)?;

    let manifest_idx = find_zip_manifest_index(&mut archive)
        .ok_or_else(|| format!("{}，不是合法的主题包", theme_manifest_missing_message()))?;
    let mut entry = archive
        .by_index(manifest_idx)
        .map_err(|e| format!("无法读取主题配置文件: {e}"))?;
    let mut buf = Vec::new();
    entry
        .by_ref()
        .take((MAX_THEME_MANIFEST_SIZE + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("读取主题配置失败: {e}"))?;
    if buf.len() > MAX_THEME_MANIFEST_SIZE {
        return Err(format!("主题配置文件超过 {MAX_THEME_MANIFEST_SIZE} 字节限制"));
    }
    let theme: Theme =
        serde_json::from_slice(&buf).map_err(|e| format!("主题配置格式错误: {e}"))?;
    if !is_localized_text(&theme.name) || theme.short.is_empty() {
        return Err("主题配置缺少必填字段（name、short）".to_string());
    }
    if !is_valid_theme_short(&theme.short) {
        return Err("主题short字段格式无效，只允许字母、数字、下划线和连字符".to_string());
    }
    theme.validate_configuration()?;
    Ok(theme)
}

pub fn extract_and_validate_theme(state: &AppState, zip_path: &Path) -> Result<Theme, String> {
    let _guard = state.theme_mutation_mu.lock().unwrap();
    let theme = peek_theme_from_zip(zip_path)?;

    let file = fs::File::open(zip_path).map_err(|e| format!("无法打开ZIP文件: {e}"))?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| format!("无法打开ZIP文件: {e}"))?;

    let themes_dir = state.db.data_dir.join("theme");
    fs::create_dir_all(&themes_dir).map_err(|e| format!("创建主题目录失败: {e}"))?;
    let stage_dir = themes_dir.join(format!(
        ".stage-{}-{}",
        theme.short,
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&stage_dir).map_err(|e| format!("创建主题暂存目录失败: {e}"))?;

    let mut total_written: u64 = 0;
    let mut has_index = false;
    let extract_res: Result<(), String> = (|| {
        for i in 0..archive.len() {
            let mut f = archive.by_index(i).map_err(|e| format!("打开压缩文件失败: {e}"))?;
            let clean = clean_zip_entry_name(f.name())
                .ok_or_else(|| format!("主题文件包含不安全路径: {}", f.name()))?;
            let Some(target) = safe_join(&stage_dir, &clean) else {
                return Err(format!("主题文件包含不安全路径: {}", f.name()));
            };
            if clean == "dist/index.html" {
                has_index = true;
            }
            if f.is_dir() {
                fs::create_dir_all(&target).map_err(|e| format!("创建目录失败: {e}"))?;
                continue;
            }
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|e| format!("创建目录失败: {e}"))?;
            }
            let mut out = fs::File::create(&target).map_err(|e| format!("写入文件失败: {e}"))?;
            let mut buf = [0u8; 16384];
            let mut entry_written: u64 = 0;
            loop {
                let n = f.read(&mut buf).map_err(|e| format!("读取压缩文件失败: {e}"))?;
                if n == 0 {
                    break;
                }
                entry_written += n as u64;
                total_written += n as u64;
                if entry_written > MAX_THEME_FILE_SIZE || total_written > MAX_THEME_EXTRACTED_SIZE {
                    return Err("主题压缩包解压大小超过限制".to_string());
                }
                out.write_all(&buf[..n])
                    .map_err(|e| format!("写入文件失败: {e}"))?;
            }
        }
        if !has_index {
            return Err("主题缺少 dist/index.html 入口文件".to_string());
        }
        Ok(())
    })();

    if let Err(err) = extract_res {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(err);
    }

    let final_dir = themes_dir.join(&theme.short);
    let backup_dir = themes_dir.join(format!(
        ".backup-{}-{}",
        theme.short,
        uuid::Uuid::new_v4().simple()
    ));
    let had_prev = final_dir.exists();
    if had_prev {
        if let Err(e) = fs::rename(&final_dir, &backup_dir) {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(format!("替换旧主题失败: {e}"));
        }
    }
    if let Err(e) = fs::rename(&stage_dir, &final_dir) {
        if had_prev {
            let _ = fs::rename(&backup_dir, &final_dir);
        }
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(format!("安装主题失败: {e}"));
    }
    if had_prev {
        let _ = fs::remove_dir_all(&backup_dir);
    }
    if !theme.preview.trim().is_empty() {
        ensure_theme_preview_card(&state.db.data_dir, &theme.short, &theme.preview);
    }
    Ok(theme)
}

fn validate_zip_archive(archive: &mut zip::ZipArchive<fs::File>) -> Result<(), String> {
    if archive.len() > MAX_THEME_ARCHIVE_FILES {
        return Err(format!("主题压缩包文件数超过 {MAX_THEME_ARCHIVE_FILES} 限制"));
    }
    let mut total_uncompressed: u64 = 0;
    for i in 0..archive.len() {
        let f = archive.by_index(i).map_err(|e| format!("无效的ZIP条目: {e}"))?;
        if f.size() > MAX_THEME_FILE_SIZE {
            return Err("主题压缩包内单个文件超过大小限制".to_string());
        }
        total_uncompressed = total_uncompressed.saturating_add(f.size());
        if total_uncompressed > MAX_THEME_EXTRACTED_SIZE {
            return Err("主题压缩包解压总大小超过限制".to_string());
        }
        if clean_zip_entry_name(f.name()).is_none() {
            return Err(format!("主题文件包含不安全路径: {}", f.name()));
        }
    }
    Ok(())
}

fn clean_zip_entry_name(raw: &str) -> Option<String> {
    let norm = raw.replace('\\', "/");
    let trimmed = norm.trim_start_matches("./");
    if trimmed.is_empty() || trimmed.starts_with('/') {
        return None;
    }
    let mut parts = Vec::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(p) => parts.push(p.to_string_lossy().to_string()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn find_zip_manifest_index(archive: &mut zip::ZipArchive<fs::File>) -> Option<usize> {
    let mut fallback_idx = None;
    for i in 0..archive.len() {
        if let Ok(f) = archive.by_index(i) {
            if let Some(root_name) = theme_manifest_root_name(f.name()) {
                if root_name == crate::web::public_ui::THEME_MANIFEST_FILE {
                    return Some(i);
                }
                fallback_idx = Some(i);
            }
        }
    }
    fallback_idx
}

pub async fn update_theme(State(state): State<Arc<AppState>>, req: Request<Body>) -> Response {
    #[derive(Deserialize)]
    struct UpdateReq {
        #[serde(default)]
        short: String,
        #[serde(default)]
        url: String,
        #[serde(default)]
        git_owner: String,
        #[serde(default)]
        git_repo: String,
    }
    let body = match to_bytes(req.into_body(), 1 << 20).await {
        Ok(b) => b,
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, &format!("参数错误: {e}")),
    };
    let parsed = match serde_json::from_slice::<UpdateReq>(&body) {
        Ok(v) if !v.short.is_empty() => v,
        Ok(_) => return respond_error(StatusCode::BAD_REQUEST, "参数错误: short is required"),
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, &format!("参数错误: {e}")),
    };
    if !is_valid_theme_short(&parsed.short) {
        return respond_error(StatusCode::BAD_REQUEST, "无效的主题名称");
    }
    let theme_dir = state.db.data_dir.join("theme").join(&parsed.short);
    let Some(manifest_path) = find_theme_manifest_in_dir(&theme_dir) else {
        return respond_error(StatusCode::NOT_FOUND, "主题不存在");
    };
    let theme_info = match load_theme_config(&manifest_path) {
        Ok(t) => t,
        Err(e) => {
            return respond_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("读取主题配置失败: {e}"),
            );
        }
    };

    let proxy = github_proxy_value(&state);
    let mut theme_file: Option<PathBuf> = None;

    if !theme_info.url.is_empty() {
        let dl_target = if let Some((owner, repo)) = is_github_repo_url(&theme_info.url) {
            themehttp::resolve_github_latest_release(&owner, &repo, &proxy)
                .await
                .ok()
                .map(|(_, dl)| dl)
        } else {
            Some(theme_info.url.clone())
        };
        if let Some(u) = dl_target {
            if let Ok(p) = download_theme_archive(&state, &u).await {
                theme_file = Some(p);
            }
        }
    }

    if theme_file.is_none() {
        if !parsed.git_owner.is_empty() && !parsed.git_repo.is_empty() {
            let dl = match themehttp::resolve_github_latest_release(
                &parsed.git_owner,
                &parsed.git_repo,
                &proxy,
            )
            .await
            {
                Ok((_, dl)) => dl,
                Err(e) => {
                    return respond_error(
                        StatusCode::BAD_REQUEST,
                        &format!("从GitHub获取下载链接失败: {e}"),
                    );
                }
            };
            match download_theme_archive(&state, &dl).await {
                Ok(p) => theme_file = Some(p),
                Err(e) => {
                    return respond_error(
                        StatusCode::BAD_REQUEST,
                        &format!("从GitHub下载主题失败: {e}"),
                    );
                }
            }
        } else if !parsed.url.is_empty() {
            let dl = if let Some((owner, repo)) = is_github_repo_url(&parsed.url) {
                match themehttp::resolve_github_latest_release(&owner, &repo, &proxy).await {
                    Ok((_, dl)) => dl,
                    Err(e) => {
                        return respond_error(
                            StatusCode::BAD_REQUEST,
                            &format!("从GitHub获取下载链接失败: {e}"),
                        );
                    }
                }
            } else {
                parsed.url.clone()
            };
            match download_theme_archive(&state, &dl).await {
                Ok(p) => theme_file = Some(p),
                Err(e) => {
                    return respond_error(
                        StatusCode::BAD_REQUEST,
                        &format!("从新URL下载主题失败: {e}"),
                    );
                }
            }
        }
    }

    let Some(zip_path) = theme_file else {
        return respond_error(
            StatusCode::BAD_REQUEST,
            "无法下载主题，请提供有效的URL或GitHub仓库信息",
        );
    };

    let res = (|| -> Result<Theme, String> {
        let peeked = peek_theme_from_zip(&zip_path)?;
        if peeked.short != parsed.short {
            return Err("更新包主题标识与当前主题不一致".to_string());
        }
        extract_and_validate_theme(&state, &zip_path)
    })();
    let _ = fs::remove_file(&zip_path);

    match res {
        Ok(updated) => respond_success_message("主题更新成功", json!(updated)),
        Err(e) => respond_error(StatusCode::BAD_REQUEST, &e),
    }
}

pub async fn import_theme(
    State(state): State<Arc<AppState>>,
    Query(query): Query<HashMap<String, String>>,
    req: Request<Body>,
) -> Response {
    #[derive(Deserialize)]
    struct ImportReq {
        #[serde(default)]
        url: String,
    }
    let body = match to_bytes(req.into_body(), 1 << 20).await {
        Ok(b) => b,
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, &format!("参数错误: {e}")),
    };
    let parsed = match serde_json::from_slice::<ImportReq>(&body) {
        Ok(v) if !v.url.trim().is_empty() => v,
        Ok(_) => return respond_error(StatusCode::BAD_REQUEST, "参数错误: url is required"),
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, &format!("参数错误: {e}")),
    };

    let proxy = github_proxy_value(&state);
    let dl = if let Some((owner, repo)) = is_github_repo_url(&parsed.url) {
        match themehttp::resolve_github_latest_release(&owner, &repo, &proxy).await {
            Ok((_, u)) => u,
            Err(e) => {
                return respond_error(
                    StatusCode::BAD_REQUEST,
                    &format!("从GitHub获取下载链接失败: {e}"),
                );
            }
        }
    } else {
        parsed.url.clone()
    };

    let zip_path = match download_theme_archive(&state, &dl).await {
        Ok(p) => p,
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, &format!("下载主题失败: {e}")),
    };

    let preview = query.get("preview").map(String::as_str) == Some("true");
    if preview {
        let res = peek_theme_from_zip(&zip_path);
        let _ = fs::remove_file(&zip_path);
        return match res {
            Ok(theme) => {
                let exists = state.db.data_dir.join("theme").join(&theme.short).exists();
                respond_success(json!({"theme": theme, "exists": exists}))
            }
            Err(e) => respond_error(StatusCode::BAD_REQUEST, &e),
        };
    }

    let peek_res = peek_theme_from_zip(&zip_path);
    let theme_info = match peek_res {
        Ok(t) => t,
        Err(e) => {
            let _ = fs::remove_file(&zip_path);
            return respond_error(StatusCode::BAD_REQUEST, &e);
        }
    };
    let overwritten = state
        .db
        .data_dir
        .join("theme")
        .join(&theme_info.short)
        .exists();
    let extract_res = extract_and_validate_theme(&state, &zip_path);
    let _ = fs::remove_file(&zip_path);

    match extract_res {
        Ok(installed) => {
            let msg = if overwritten {
                "主题导入成功（已覆盖同名主题）"
            } else {
                "主题导入成功"
            };
            respond_success_message(msg, json!(installed))
        }
        Err(e) => respond_error(StatusCode::BAD_REQUEST, &e),
    }
}

pub async fn update_theme_settings(
    State(state): State<Arc<AppState>>,
    Query(query): Query<HashMap<String, String>>,
    req: Request<Body>,
) -> Response {
    let theme = query.get("theme").map(String::as_str).unwrap_or("");
    if theme.is_empty() {
        return respond_error(StatusCode::BAD_REQUEST, "主题名称不能为空");
    }
    let body = match to_bytes(req.into_body(), 1 << 20).await {
        Ok(b) => b,
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, &format!("参数错误: {e}")),
    };
    let parsed: Map<String, Value> = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, &format!("参数错误: {e}")),
    };
    let data = match serde_json::to_string(&parsed) {
        Ok(s) => s,
        Err(e) => {
            return respond_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("生成主题配置失败: {e}"),
            );
        }
    };
    if let Err(e) = state.db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO theme_configurations (short, data) VALUES (?1, ?2)
             ON CONFLICT(short) DO UPDATE SET data = excluded.data",
            params![theme, data],
        )?;
        Ok(())
    }) {
        return respond_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("保存主题配置失败: {e}"),
        );
    }
    respond_success(Value::Null)
}

// --- Batch Theme Update & Auto-Update Schedule ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThemeUpdateItem {
    pub short: String,
    #[serde(skip_serializing_if = "Value::is_null", default)]
    pub name: Value,
    pub status: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub version: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ThemeUpdateSummary {
    pub results: Vec<ThemeUpdateItem>,
    pub updated: usize,
    pub current: usize,
    pub skipped: usize,
    pub failed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThemeAutoUpdateView {
    pub enabled: bool,
    pub interval_hours: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_run_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_run_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_summary: Option<ThemeUpdateSummary>,
}

fn theme_versions_equal(a: &str, b: &str) -> bool {
    let norm = |s: &str| {
        let lower = s.trim().to_ascii_lowercase();
        lower.strip_prefix('v').unwrap_or(&lower).to_string()
    };
    let la = norm(a);
    let lb = norm(b);
    !la.is_empty() && la == lb
}

const THEME_AUTO_UPDATE_IDLE_WAIT: Duration = Duration::from_secs(6 * 3600);
const THEME_AUTO_UPDATE_BUSY_DELAY_SECS: i64 = 5 * 60;

#[derive(Debug)]
pub enum ThemeUpdateAllError {
    Busy,
    Failed(String),
}

struct ThemeUpdateBusyGuard<'a> {
    flag: &'a AtomicBool,
}

impl<'a> ThemeUpdateBusyGuard<'a> {
    fn try_acquire(flag: &'a AtomicBool) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self { flag })
    }
}

impl Drop for ThemeUpdateBusyGuard<'_> {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

pub async fn update_all_installed_themes(
    state: &AppState,
) -> Result<ThemeUpdateSummary, ThemeUpdateAllError> {
    let _busy =
        ThemeUpdateBusyGuard::try_acquire(&state.theme_update_all_busy).ok_or(ThemeUpdateAllError::Busy)?;
    let themes = installed_themes(&state.db.data_dir).map_err(ThemeUpdateAllError::Failed)?;
    let proxy = github_proxy_value(state);
    let mut summary = ThemeUpdateSummary::default();
    for theme in themes {
        let item = update_single_theme_latest(state, &theme, &proxy).await;
        match item.status.as_str() {
            "updated" => summary.updated += 1,
            "current" => summary.current += 1,
            "skipped" => summary.skipped += 1,
            _ => summary.failed += 1,
        }
        summary.results.push(item);
    }
    Ok(summary)
}

pub async fn update_all_themes(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
) -> Response {
    match update_all_installed_themes(&state).await {
        Err(ThemeUpdateAllError::Busy) => {
            respond_error(StatusCode::CONFLICT, "已有主题更新正在进行")
        }
        Err(ThemeUpdateAllError::Failed(e)) => {
            auditlog::event_pairs(
                &state.db,
                &auth.remote_ip,
                auth.user_uuid(),
                "error",
                "audit.theme_update_all_fail",
                &[("error", &e)],
            );
            respond_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("读取主题目录失败: {e}"),
            )
        }
        Ok(summary) => {
            auditlog::event_pairs(
                &state.db,
                &auth.remote_ip,
                auth.user_uuid(),
                "info",
                "audit.theme_update_all",
                &[
                    ("updated", &summary.updated.to_string()),
                    ("current", &summary.current.to_string()),
                    ("skipped", &summary.skipped.to_string()),
                    ("failed", &summary.failed.to_string()),
                ],
            );
            respond_success_message("主题更新完成", json!(summary))
        }
    }
}

async fn update_single_theme_latest(
    state: &AppState,
    theme: &Theme,
    proxy: &str,
) -> ThemeUpdateItem {
    let mut item = ThemeUpdateItem {
        short: theme.short.clone(),
        name: theme.name.clone(),
        status: "failed".to_string(),
        version: theme.version.clone(),
        message: String::new(),
    };
    let raw_url = theme.url.trim();
    if raw_url.is_empty() {
        item.status = "skipped".to_string();
        item.message = "没有来源地址，无法自动更新".to_string();
        return item;
    }

    let download_url = if let Some((owner, repo)) = is_github_repo_url(raw_url) {
        match themehttp::resolve_github_latest_release(&owner, &repo, proxy).await {
            Ok((tag, dl)) => {
                if theme_versions_equal(&theme.version, &tag) {
                    item.status = "current".to_string();
                    item.message = "已是最新版本".to_string();
                    return item;
                }
                if dl.trim().is_empty() {
                    item.message = "GitHub release中没有可下载的资源".to_string();
                    return item;
                }
                dl
            }
            Err(e) => {
                item.message = format!("从GitHub获取下载链接失败: {e}");
                return item;
            }
        }
    } else {
        raw_url.to_string()
    };

    let zip_path = match download_theme_archive(state, &download_url).await {
        Ok(p) => p,
        Err(e) => {
            item.message = format!("下载主题失败: {e}");
            return item;
        }
    };

    let peek = peek_theme_from_zip(&zip_path);
    let downloaded = match peek {
        Ok(t) => t,
        Err(e) => {
            let _ = fs::remove_file(&zip_path);
            item.message = e;
            return item;
        }
    };
    if downloaded.short != theme.short {
        let _ = fs::remove_file(&zip_path);
        item.message = "更新包主题标识与当前主题不一致".to_string();
        return item;
    }
    if theme_versions_equal(&downloaded.version, &theme.version) {
        let _ = fs::remove_file(&zip_path);
        item.status = "current".to_string();
        item.message = "已是最新版本".to_string();
        return item;
    }
    let updated = match extract_and_validate_theme(state, &zip_path) {
        Ok(u) => u,
        Err(e) => {
            let _ = fs::remove_file(&zip_path);
            item.message = e;
            return item;
        }
    };
    let _ = fs::remove_file(&zip_path);
    item.status = "updated".to_string();
    item.name = updated.name;
    item.version = updated.version;
    item.message = "主题更新成功".to_string();
    item
}

fn load_theme_auto_update_view(state: &AppState) -> ThemeAutoUpdateView {
    let enabled = state
        .config
        .get_bool_no_write(config::THEME_AUTO_UPDATE_ENABLED_KEY, false);
    let raw_hours = state.config.get_i64_no_write(
        config::THEME_AUTO_UPDATE_INTERVAL_HOURS_KEY,
        config::THEME_AUTO_UPDATE_DEFAULT_INTERVAL_HOURS,
    );
    let interval_hours = if (config::THEME_AUTO_UPDATE_INTERVAL_MIN_HOURS
        ..=config::THEME_AUTO_UPDATE_INTERVAL_MAX_HOURS)
        .contains(&raw_hours)
    {
        raw_hours
    } else {
        config::THEME_AUTO_UPDATE_DEFAULT_INTERVAL_HOURS
    };
    let next_run_at = if enabled {
        let v = state
            .config
            .get_i64_no_write(config::THEME_AUTO_UPDATE_NEXT_UNIX_KEY, 0);
        if v > 0 { Some(v) } else { None }
    } else {
        None
    };
    let last_run_at = {
        let v = state
            .config
            .get_i64_no_write(config::THEME_AUTO_UPDATE_LAST_UNIX_KEY, 0);
        if v > 0 { Some(v) } else { None }
    };
    let last_summary = if last_run_at.is_some() {
        state
            .config
            .get_value(config::THEME_AUTO_UPDATE_LAST_SUMMARY_KEY)
            .ok()
            .flatten()
            .and_then(|v| serde_json::from_value::<ThemeUpdateSummary>(v).ok())
    } else {
        None
    };
    ThemeAutoUpdateView {
        enabled,
        interval_hours,
        next_run_at,
        last_run_at,
        last_summary,
    }
}

pub async fn get_theme_auto_update(State(state): State<Arc<AppState>>) -> Response {
    respond_success(json!(load_theme_auto_update_view(&state)))
}

pub async fn set_theme_auto_update(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    #[derive(Deserialize)]
    struct AutoReq {
        #[serde(default)]
        enabled: bool,
        #[serde(default)]
        interval_hours: i64,
    }
    let body = match to_bytes(req.into_body(), 64 << 10).await {
        Ok(b) => b,
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, &format!("参数错误: {e}")),
    };
    let parsed: AutoReq = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, &format!("参数错误: {e}")),
    };
    if !(config::THEME_AUTO_UPDATE_INTERVAL_MIN_HOURS
        ..=config::THEME_AUTO_UPDATE_INTERVAL_MAX_HOURS)
        .contains(&parsed.interval_hours)
    {
        return respond_error(
            StatusCode::BAD_REQUEST,
            &format!(
                "更新间隔需要是 {} 到 {} 之间的小时数",
                config::THEME_AUTO_UPDATE_INTERVAL_MIN_HOURS,
                config::THEME_AUTO_UPDATE_INTERVAL_MAX_HOURS
            ),
        );
    }
    let prev = load_theme_auto_update_view(&state);
    let next_unix = if parsed.enabled {
        Utc::now().timestamp() + parsed.interval_hours * 3600
    } else {
        0
    };
    let mut updates = Map::new();
    updates.insert(
        config::THEME_AUTO_UPDATE_ENABLED_KEY.to_string(),
        json!(parsed.enabled),
    );
    updates.insert(
        config::THEME_AUTO_UPDATE_INTERVAL_HOURS_KEY.to_string(),
        json!(parsed.interval_hours),
    );
    updates.insert(
        config::THEME_AUTO_UPDATE_NEXT_UNIX_KEY.to_string(),
        json!(next_unix),
    );
    if let Err(e) = state.config.set_many(&updates) {
        return respond_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("保存自动更新设置失败: {e}"),
        );
    }
    if parsed.enabled && !prev.enabled {
        auditlog::event_pairs(
            &state.db,
            &auth.remote_ip,
            auth.user_uuid(),
            "info",
            "audit.theme_auto_update_on",
            &[("hours", &parsed.interval_hours.to_string())],
        );
    } else if !parsed.enabled && prev.enabled {
        auditlog::event(
            &state.db,
            &auth.remote_ip,
            auth.user_uuid(),
            "info",
            "audit.theme_auto_update_off",
            None,
        );
    } else if parsed.enabled && prev.interval_hours != parsed.interval_hours {
        auditlog::event_pairs(
            &state.db,
            &auth.remote_ip,
            auth.user_uuid(),
            "info",
            "audit.theme_auto_update_interval",
            &[("hours", &parsed.interval_hours.to_string())],
        );
    }
    state.theme_auto_update_wake.notify_one();
    respond_success_message(
        "自动更新设置已保存",
        json!(load_theme_auto_update_view(&state)),
    )
}

fn theme_auto_update_enabled(state: &AppState) -> bool {
    state
        .config
        .get_bool_no_write(config::THEME_AUTO_UPDATE_ENABLED_KEY, false)
}

fn theme_auto_update_interval_hours(state: &AppState) -> i64 {
    let raw = state.config.get_i64_no_write(
        config::THEME_AUTO_UPDATE_INTERVAL_HOURS_KEY,
        config::THEME_AUTO_UPDATE_DEFAULT_INTERVAL_HOURS,
    );
    if (config::THEME_AUTO_UPDATE_INTERVAL_MIN_HOURS
        ..=config::THEME_AUTO_UPDATE_INTERVAL_MAX_HOURS)
        .contains(&raw)
    {
        raw
    } else {
        config::THEME_AUTO_UPDATE_DEFAULT_INTERVAL_HOURS
    }
}

fn theme_auto_update_delay(now_unix: i64, enabled: bool, next_unix: i64) -> Duration {
    if !enabled {
        return THEME_AUTO_UPDATE_IDLE_WAIT;
    }
    if next_unix <= 0 {
        return Duration::ZERO;
    }
    let diff = next_unix - now_unix;
    if diff < 1 {
        Duration::ZERO
    } else {
        Duration::from_secs(diff as u64)
    }
}

pub async fn run_theme_auto_update_once(state: &AppState) {
    if !theme_auto_update_enabled(state) {
        return;
    }
    let res = update_all_installed_themes(state).await;
    let now = Utc::now().timestamp();
    let hours = theme_auto_update_interval_hours(state);
    let next = now + hours * 3600;
    if let Err(ThemeUpdateAllError::Busy) = res {
        let postponed = now + THEME_AUTO_UPDATE_BUSY_DELAY_SECS;
        if let Err(err) = state
            .config
            .set(config::THEME_AUTO_UPDATE_NEXT_UNIX_KEY, &postponed)
        {
            log::error("theme", &format!("failed to postpone theme auto update: {err}"));
        }
        log::info(
            "theme",
            "theme auto update skipped because another update is running",
        );
        return;
    }
    let mut values = Map::new();
    values.insert(config::THEME_AUTO_UPDATE_NEXT_UNIX_KEY.to_string(), json!(next));
    values.insert(config::THEME_AUTO_UPDATE_LAST_UNIX_KEY.to_string(), json!(now));
    match res {
        Err(ThemeUpdateAllError::Failed(err)) => {
            auditlog::event_pairs(
                &state.db,
                "",
                "",
                "error",
                "audit.theme_auto_update_fail",
                &[("error", &err)],
            );
            log::error("theme", &format!("theme auto update failed: {err}"));
        }
        Ok(summary) => {
            values.insert(
                config::THEME_AUTO_UPDATE_LAST_SUMMARY_KEY.to_string(),
                json!(&summary),
            );
            auditlog::event_pairs(
                &state.db,
                "",
                "",
                "info",
                "audit.theme_auto_update_run",
                &[
                    ("updated", &summary.updated.to_string()),
                    ("current", &summary.current.to_string()),
                    ("skipped", &summary.skipped.to_string()),
                    ("failed", &summary.failed.to_string()),
                ],
            );
            log::info(
                "theme",
                &format!(
                    "theme auto update finished: updated={} current={} skipped={} failed={}",
                    summary.updated, summary.current, summary.skipped, summary.failed
                ),
            );
        }
        Err(ThemeUpdateAllError::Busy) => unreachable!(),
    }
    if let Err(err) = state.config.set_many(&values) {
        log::error("theme", &format!("failed to save theme auto update result: {err}"));
    }
}

pub fn spawn_theme_auto_update(
    state: Arc<AppState>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut loaded = false;
        let mut prev_enabled = false;
        let mut prev_hours = config::THEME_AUTO_UPDATE_DEFAULT_INTERVAL_HOURS;
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let enabled = theme_auto_update_enabled(&state);
            let hours = theme_auto_update_interval_hours(&state);
            if !loaded {
                loaded = true;
                prev_enabled = enabled;
                prev_hours = hours;
            } else if enabled && (!prev_enabled || prev_hours != hours) {
                let next = Utc::now().timestamp() + hours * 3600;
                if let Err(err) = state
                    .config
                    .set(config::THEME_AUTO_UPDATE_NEXT_UNIX_KEY, &next)
                {
                    log::error(
                        "theme",
                        &format!("failed to reschedule theme auto update: {err}"),
                    );
                }
                prev_enabled = true;
                prev_hours = hours;
            } else {
                prev_enabled = enabled;
                prev_hours = hours;
            }

            let next_unix = state
                .config
                .get_i64_no_write(config::THEME_AUTO_UPDATE_NEXT_UNIX_KEY, 0);
            let delay = theme_auto_update_delay(Utc::now().timestamp(), enabled, next_unix);
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = state.theme_auto_update_wake.notified() => {}
                _ = tokio::time::sleep(delay) => {
                    if enabled {
                        run_theme_auto_update_once(&state).await;
                    }
                }
            }
        }
    })
}

// --- Theme Market ---

fn default_market_sources() -> Vec<ThemeMarketSource> {
    vec![ThemeMarketSource {
        id: "official".to_string(),
        name: "Official".to_string(),
        url: DEFAULT_THEME_MARKET_URL.to_string(),
        enabled: true,
    }]
}

fn get_market_sources(state: &AppState) -> Result<Vec<ThemeMarketSource>, String> {
    state
        .config
        .get_as::<Vec<ThemeMarketSource>>(
            config::THEME_MARKET_SOURCES_KEY,
            Some(default_market_sources()),
        )
}

fn save_market_sources(state: &AppState, sources: &[ThemeMarketSource]) -> Result<(), String> {
    state
        .config
        .set(config::THEME_MARKET_SOURCES_KEY, &sources)
}

fn normalize_market_source(mut src: ThemeMarketSource) -> Result<ThemeMarketSource, String> {
    src.id = src.id.trim().to_string();
    src.name = src.name.trim().to_string();
    src.url = src.url.trim().to_string();
    if src.name.is_empty() {
        return Err("source name is required".to_string());
    }
    let parsed = Url::parse(&src.url)
        .map_err(|_| "source URL must be a valid HTTP or HTTPS URL".to_string())?;
    let scheme = parsed.scheme();
    if (scheme != "http" && scheme != "https")
        || parsed.host_str().unwrap_or("").is_empty()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err("source URL must be a valid HTTP or HTTPS URL".to_string());
    }
    Ok(src)
}

pub async fn list_theme_market_sources(State(state): State<Arc<AppState>>) -> Response {
    match get_market_sources(&state) {
        Ok(s) => respond_success(json!(s)),
        Err(e) => respond_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Failed to load theme market sources: {e}"),
        ),
    }
}

pub async fn create_theme_market_source(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
) -> Response {
    let body = match to_bytes(req.into_body(), 64 << 10).await {
        Ok(b) => b,
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, &format!("Invalid request: {e}")),
    };
    let parsed: ThemeMarketSource = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, &format!("Invalid request: {e}")),
    };
    let mut source = match normalize_market_source(parsed) {
        Ok(s) => s,
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, &e),
    };
    source.id = hex::encode(random::random_bytes(12));
    let mut sources = match get_market_sources(&state) {
        Ok(s) => s,
        Err(e) => {
            return respond_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to load theme market sources: {e}"),
            );
        }
    };
    if sources.iter().any(|s| s.url == source.url) {
        return respond_error(StatusCode::CONFLICT, "A source with this URL already exists");
    }
    sources.push(source.clone());
    if let Err(e) = save_market_sources(&state, &sources) {
        return respond_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Failed to save theme market source: {e}"),
        );
    }
    respond_success_message("Theme market source created", json!(source))
}

pub async fn update_theme_market_source(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    req: Request<Body>,
) -> Response {
    let body = match to_bytes(req.into_body(), 64 << 10).await {
        Ok(b) => b,
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, &format!("Invalid request: {e}")),
    };
    let mut parsed: ThemeMarketSource = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, &format!("Invalid request: {e}")),
    };
    parsed.id = id;
    let update = match normalize_market_source(parsed) {
        Ok(s) => s,
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, &e),
    };
    let mut sources = match get_market_sources(&state) {
        Ok(s) => s,
        Err(e) => {
            return respond_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to load theme market sources: {e}"),
            );
        }
    };
    let mut found = false;
    let mut old_url = String::new();
    for item in &mut sources {
        if item.id == update.id {
            old_url = item.url.clone();
            *item = update.clone();
            found = true;
        } else if item.url == update.url {
            return respond_error(StatusCode::CONFLICT, "A source with this URL already exists");
        }
    }
    if !found {
        return respond_error(StatusCode::NOT_FOUND, "Theme market source not found");
    }
    if let Err(e) = save_market_sources(&state, &sources) {
        return respond_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Failed to save theme market source: {e}"),
        );
    }
    {
        let mut cache = state.theme_market_cache.lock().unwrap();
        cache.items.remove(&old_url);
        cache.items.remove(&update.url);
    }
    respond_success_message("Theme market source updated", json!(update))
}

pub async fn delete_theme_market_source(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let sources = match get_market_sources(&state) {
        Ok(s) => s,
        Err(e) => {
            return respond_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to load theme market sources: {e}"),
            );
        }
    };
    let mut deleted_url = None;
    let mut next = Vec::with_capacity(sources.len());
    for s in sources {
        if s.id == id {
            deleted_url = Some(s.url);
        } else {
            next.push(s);
        }
    }
    let Some(old_url) = deleted_url else {
        return respond_error(StatusCode::NOT_FOUND, "Theme market source not found");
    };
    if let Err(e) = save_market_sources(&state, &next) {
        return respond_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Failed to delete theme market source: {e}"),
        );
    }
    state
        .theme_market_cache
        .lock()
        .unwrap()
        .items
        .remove(&old_url);
    respond_success_message("Theme market source deleted", Value::Null)
}

#[derive(Serialize)]
struct ThemeMarketSourceStatus {
    id: String,
    name: String,
    url: String,
    count: usize,
    #[serde(skip_serializing_if = "String::is_empty")]
    error: String,
}

async fn fetch_market_catalog(
    state: &AppState,
    source: &ThemeMarketSource,
    force: bool,
) -> Result<Vec<ThemeMarketTheme>, String> {
    if !force {
        let cache = state.theme_market_cache.lock().unwrap();
        if let Some(entry) = cache.items.get(&source.url) {
            if Instant::now() < entry.expires_at {
                return Ok(entry.themes.clone());
            }
        }
    }
    let proxy = github_proxy_value(state);
    let url = themehttp::rewrite_github_url(&source.url, &proxy);
    let data = themehttp::download_bytes(&url, themehttp::MAX_CATALOG, &[])
        .await
        .map_err(|e| e.to_string())?;
    let mut themes = parse_market_catalog(&data)?;
    for t in &mut themes {
        validate_market_theme(t)?;
        let clean_sha = t.sha256.trim().to_ascii_lowercase();
        t.sha256 = clean_sha
            .strip_prefix("sha256:")
            .unwrap_or(&clean_sha)
            .to_string();
        t.installable = !t.download.trim().is_empty() && !t.sha256.is_empty();
        t.source_id = source.id.clone();
        t.source_name = source.name.clone();
    }
    state.theme_market_cache.lock().unwrap().items.insert(
        source.url.clone(),
        CachedThemeMarketCatalog {
            themes: themes.clone(),
            expires_at: Instant::now() + MARKET_CACHE_TTL,
        },
    );
    Ok(themes)
}

fn parse_market_catalog(data: &[u8]) -> Result<Vec<ThemeMarketTheme>, String> {
    #[derive(Deserialize)]
    struct CatalogObj {
        themes: Option<Vec<ThemeMarketTheme>>,
    }
    if let Ok(cat) = serde_json::from_slice::<CatalogObj>(data) {
        if let Some(themes) = cat.themes {
            return Ok(themes);
        }
    }
    if let Ok(list) = serde_json::from_slice::<Vec<ThemeMarketTheme>>(data) {
        return Ok(list);
    }
    let single: ThemeMarketTheme =
        serde_json::from_slice(data).map_err(|e| format!("invalid market catalog JSON: {e}"))?;
    if single.short.is_empty() {
        return Err("market catalog must contain a themes array or a theme object".to_string());
    }
    Ok(vec![single])
}

fn validate_market_url_syntax(raw_url: &str) -> Result<(), String> {
    let parsed = Url::parse(raw_url)
        .map_err(|_| "must be a valid HTTP or HTTPS URL".to_string())?;
    let scheme = parsed.scheme();
    if (scheme != "http" && scheme != "https")
        || parsed.host_str().unwrap_or("").is_empty()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err("must be a valid HTTP or HTTPS URL".to_string());
    }
    Ok(())
}

pub fn validate_market_theme(theme: &ThemeMarketTheme) -> Result<(), String> {
    if !is_localized_text(&theme.name)
        || theme.short.is_empty()
        || theme.version.is_empty()
        || !is_localized_text(&theme.author)
    {
        return Err("name, short, version and author are required".to_string());
    }
    if !is_valid_theme_short(&theme.short) {
        return Err("short contains invalid characters".to_string());
    }
    let download = theme.download.trim();
    let sha256_raw = theme.sha256.trim();
    if download.is_empty() != sha256_raw.is_empty() {
        return Err("download and sha256 must be provided together".to_string());
    }
    for (field, value, optional) in [
        ("url", theme.url.trim(), false),
        ("preview", theme.preview.trim(), true),
        ("download", download, true),
    ] {
        if optional && value.is_empty() {
            continue;
        }
        if let Err(err) = validate_market_url_syntax(value) {
            return Err(format!("{field}: {err}"));
        }
    }
    if !sha256_raw.is_empty() {
        let clean = sha256_raw.to_ascii_lowercase();
        let hex_part = clean.strip_prefix("sha256:").unwrap_or(&clean);
        if hex_part.len() != 64 || hex::decode(hex_part).is_err() {
            return Err("sha256 must contain 64 hexadecimal characters".to_string());
        }
    }
    Ok(())
}

pub async fn list_theme_market_catalog(
    State(state): State<Arc<AppState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let sources = match get_market_sources(&state) {
        Ok(s) => s,
        Err(e) => {
            return respond_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to load theme market sources: {e}"),
            );
        }
    };
    let force = query.get("refresh").map(String::as_str) == Some("true");
    let mut themes = Vec::new();
    let mut statuses = Vec::with_capacity(sources.len());
    for src in &sources {
        let mut st = ThemeMarketSourceStatus {
            id: src.id.clone(),
            name: src.name.clone(),
            url: src.url.clone(),
            count: 0,
            error: String::new(),
        };
        if src.enabled {
            match fetch_market_catalog(&state, src, force).await {
                Ok(items) => {
                    st.count = items.len();
                    themes.extend(items);
                }
                Err(e) => st.error = e,
            }
        }
        statuses.push(st);
    }
    respond_success(json!({"themes": themes, "sources": statuses}))
}

pub async fn install_theme_from_market(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
) -> Response {
    #[derive(Deserialize)]
    struct InstallReq {
        #[serde(default)]
        source_id: String,
        #[serde(default)]
        short: String,
    }
    let body = match to_bytes(req.into_body(), 64 << 10).await {
        Ok(b) => b,
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, &format!("Invalid request: {e}")),
    };
    let parsed = match serde_json::from_slice::<InstallReq>(&body) {
        Ok(v) if !v.source_id.is_empty() && !v.short.is_empty() => v,
        _ => return respond_error(StatusCode::BAD_REQUEST, "Invalid request: source_id and short are required"),
    };
    let sources = match get_market_sources(&state) {
        Ok(s) => s,
        Err(e) => {
            return respond_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to load theme market sources: {e}"),
            );
        }
    };
    let Some(source) = sources
        .into_iter()
        .find(|s| s.id == parsed.source_id && s.enabled)
    else {
        return respond_error(
            StatusCode::NOT_FOUND,
            "Theme market source not found or disabled",
        );
    };
    let items = match fetch_market_catalog(&state, &source, true).await {
        Ok(it) => it,
        Err(e) => {
            return respond_error(
                StatusCode::BAD_REQUEST,
                &format!("Failed to load theme market source: {e}"),
            );
        }
    };
    let Some(selected) = items.into_iter().find(|t| t.short == parsed.short) else {
        return respond_error(StatusCode::NOT_FOUND, "Theme not found in source");
    };
    if !selected.installable {
        return respond_error(
            StatusCode::BAD_REQUEST,
            "This theme does not provide an installable package",
        );
    }

    let proxy = github_proxy_value(&state);
    let dl_url = themehttp::rewrite_github_url(&selected.download, &proxy);
    let (temp_path, sum) = match themehttp::download_file(&dl_url, themehttp::MAX_ARCHIVE, "lite-market-theme").await {
        Ok(pair) => pair,
        Err(e) => {
            return respond_error(
                StatusCode::BAD_REQUEST,
                &format!("Failed to download theme: {e}"),
            );
        }
    };

    if !hex::encode(&sum).eq_ignore_ascii_case(&selected.sha256) {
        let _ = fs::remove_file(&temp_path);
        return respond_error(
            StatusCode::BAD_REQUEST,
            "Theme SHA-256 checksum does not match the market catalog",
        );
    }
    let manifest = match peek_theme_from_zip(&temp_path) {
        Ok(m) => m,
        Err(e) => {
            let _ = fs::remove_file(&temp_path);
            return respond_error(StatusCode::BAD_REQUEST, &e);
        }
    };
    if manifest.short != selected.short || manifest.version != selected.version {
        let _ = fs::remove_file(&temp_path);
        return respond_error(
            StatusCode::BAD_REQUEST,
            "Theme manifest does not match the market catalog",
        );
    }
    let installed = match extract_and_validate_theme(&state, &temp_path) {
        Ok(t) => t,
        Err(e) => {
            let _ = fs::remove_file(&temp_path);
            return respond_error(StatusCode::BAD_REQUEST, &e);
        }
    };
    let _ = fs::remove_file(&temp_path);
    respond_success_message("Theme installed from market", json!(installed))
}

pub async fn serve_theme_market_preview(
    State(state): State<Arc<AppState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let raw_url = query.get("url").map(|s| s.trim()).unwrap_or("");
    let parsed = match Url::parse(raw_url) {
        Ok(u) if matches!(u.scheme(), "http" | "https") && u.host_str().is_some() => u,
        _ => return respond_error(StatusCode::BAD_REQUEST, "Invalid preview URL"),
    };
    if let Err(e) = themehttp::validate_parsed_url(&parsed) {
        return respond_error(StatusCode::BAD_REQUEST, &format!("Invalid preview URL: {e}"));
    }

    let key = hex::encode(Sha256::digest(raw_url.as_bytes()));
    let cache_dir = state.db.data_dir.join("cache").join("theme-previews");
    if let Err(e) = fs::create_dir_all(&cache_dir) {
        return respond_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Failed to cache theme preview: {e}"),
        );
    }
    let orig_path = cache_dir.join(format!("{key}.bin"));
    let type_path = cache_dir.join(format!("{key}.type"));
    let card_path = cache_dir.join(format!("{key}.card.jpg"));

    let content_type = if let (Ok(ct), Ok(meta)) = (fs::read_to_string(&type_path), fs::metadata(&orig_path)) {
        if meta.is_file() && meta.len() > 0 {
            ct.trim().to_string()
        } else {
            match fetch_and_cache_preview(&state, raw_url, &orig_path, &type_path).await {
                Ok(t) => t,
                Err(e) => {
                    return respond_error(
                        StatusCode::BAD_GATEWAY,
                        &format!("Failed to load theme preview: {e}"),
                    );
                }
            }
        }
    } else {
        match fetch_and_cache_preview(&state, raw_url, &orig_path, &type_path).await {
            Ok(t) => t,
            Err(e) => {
                return respond_error(
                    StatusCode::BAD_GATEWAY,
                    &format!("Failed to load theme preview: {e}"),
                );
            }
        }
    };

    let mut serve_path = orig_path.clone();
    let mut serve_type = content_type;
    if query.get("card").map(String::as_str) == Some("1") {
        if card_path.is_file() && fs::metadata(&card_path).map(|m| m.len() > 0).unwrap_or(false) {
            serve_path = card_path;
            serve_type = "image/jpeg".to_string();
        } else if let Ok(raw) = fs::read(&orig_path) {
            if let Ok(Some(card)) = preview_card_jpeg(&raw) {
                if fs::write(&card_path, &card).is_ok() {
                    serve_path = card_path;
                    serve_type = "image/jpeg".to_string();
                }
            }
        }
    }

    let Ok(bytes) = fs::read(&serve_path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, &serve_type)
        .header(header::CACHE_CONTROL, "public, max-age=86400")
        .body(Body::from(bytes))
        .unwrap();
    let _ = HeaderValue::from_static("ok");
    resp.headers_mut()
        .insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    resp
}

async fn fetch_and_cache_preview(
    state: &AppState,
    raw_url: &str,
    orig_path: &Path,
    type_path: &Path,
) -> Result<String, String> {
    let proxy = github_proxy_value(state);
    let url = themehttp::rewrite_github_url(raw_url, &proxy);
    let data = themehttp::download_bytes(&url, themehttp::MAX_PREVIEW, &[])
        .await
        .map_err(|e| e.to_string())?;
    let format = image::guess_format(&data)
        .map_err(|_| "preview URL did not return an image".to_string())?;
    let ct = match format {
        ImageFormat::Png => "image/png",
        ImageFormat::Jpeg => "image/jpeg",
        ImageFormat::Gif => "image/gif",
        ImageFormat::WebP => "image/webp",
        _ => return Err("preview URL did not return a supported image".to_string()),
    };
    fs::write(orig_path, &data).map_err(|e| e.to_string())?;
    fs::write(type_path, ct.as_bytes()).map_err(|e| e.to_string())?;
    Ok(ct.to_string())
}
