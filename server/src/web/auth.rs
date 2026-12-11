use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use serde::Serialize;
use serde_json::{json, Value};
use subtle::ConstantTimeEq;

use crate::database::config::{self, ConfigStore};
use crate::database::models::User;
use crate::rpc::{Principal, PrincipalType, ROLE_ADMIN, ROLE_CLIENT, ROLE_GUEST};
use crate::utils::requestscheme;
use crate::web::security::is_api_key_valid;
use crate::web::state::AppState;

#[derive(Debug, Serialize)]
pub struct ApiResponse {
    pub status: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

pub fn respond(status_code: StatusCode, status: &str, message: &str, data: Option<Value>) -> Response {
    (
        status_code,
        axum::Json(ApiResponse {
            status: status.to_string(),
            message: message.to_string(),
            data,
        }),
    )
        .into_response()
}

pub fn respond_success(data: Value) -> Response {
    let opt = if data.is_null() { None } else { Some(data) };
    respond(StatusCode::OK, "success", "", opt)
}

pub fn respond_success_message(message: &str, data: Value) -> Response {
    let opt = if data.is_null() { None } else { Some(data) };
    respond(StatusCode::OK, "success", message, opt)
}

pub fn respond_error(status_code: StatusCode, message: &str) -> Response {
    respond(status_code, "error", message, None)
}

pub fn redirect_found(location: &str) -> Response {
    Response::builder()
        .status(StatusCode::FOUND)
        .header(header::LOCATION, location)
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::FOUND.into_response())
}

#[derive(Debug, Clone)]
pub struct AuthContext {
    pub principal: Principal,
    pub user: Option<User>,
    pub session_token: String,
    pub client_token: String,
    pub remote_ip: String,
    pub user_agent: String,
    pub temp_share_valid: bool,
    pub sensitive_2fa_verified: bool,
}

impl AuthContext {
    pub fn role(&self) -> &str {
        self.principal.primary_role()
    }

    pub fn user_uuid(&self) -> &str {
        &self.principal.user_uuid
    }

    pub fn is_api_key(&self) -> bool {
        self.principal.is_api_key || self.principal.kind == PrincipalType::ApiKey
    }
}

pub fn get_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for hdr in headers.get_all(header::COOKIE) {
        let Ok(raw) = hdr.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let trimmed = pair.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim() == name {
                    return Some(v.trim().to_string());
                }
            }
        }
    }
    None
}

pub fn build_cookie_header(
    name: &str,
    value: &str,
    max_age: i64,
    secure: bool,
    http_only: bool,
    same_site_lax: bool,
) -> HeaderValue {
    let mut parts = vec![format!("{name}={value}"), "Path=/".to_string()];
    if max_age < 0 {
        parts.push("Max-Age=0".to_string());
        parts.push("Expires=Thu, 01 Jan 1970 00:00:00 GMT".to_string());
    } else {
        parts.push(format!("Max-Age={max_age}"));
    }
    if http_only {
        parts.push("HttpOnly".to_string());
    }
    if secure {
        parts.push("Secure".to_string());
    }
    if same_site_lax {
        parts.push("SameSite=Lax".to_string());
    }
    HeaderValue::from_str(&parts.join("; ")).expect("valid cookie header")
}

pub fn has_temp_share_access(headers: &HeaderMap, cfg: &ConfigStore) -> bool {
    let Some(temp_key) = get_cookie(headers, "temp_key") else {
        return false;
    };
    if temp_key.is_empty() {
        return false;
    }
    let expire_at = cfg.get_i64_no_write(config::TEMPORY_SHARE_TOKEN_EXPIRE_AT_KEY, 0);
    let allow_key = cfg.get_string_no_write(config::TEMPORY_SHARE_TOKEN_KEY, "");
    if allow_key.is_empty() {
        return false;
    }
    if !bool::from(temp_key.as_bytes().ct_eq(allow_key.as_bytes())) {
        return false;
    }
    expire_at >= Utc::now().timestamp()
}

pub fn resolve_auth_context(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
) -> AuthContext {
    let remote_ip = requestscheme::client_ip(headers, peer);
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let temp_share_valid = has_temp_share_access(headers, &state.config);

    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim();

    // 1. API Key
    if is_api_key_valid(auth_header, &state.config) {
        return AuthContext {
            principal: Principal::api_key(),
            user: None,
            session_token: String::new(),
            client_token: String::new(),
            remote_ip,
            user_agent,
            temp_share_valid,
            sensitive_2fa_verified: false,
        };
    }

    // 2. Session Cookie (User)
    if let Some(session) = get_cookie(headers, "session_token") {
        if !session.is_empty() {
            if let Ok(uuid) = state.accounts.get_session(&session) {
                if !uuid.is_empty() {
                    if let Ok(user) = state.accounts.get_user_by_uuid(&uuid) {
                        return AuthContext {
                            principal: Principal::user(uuid),
                            user: Some(user),
                            session_token: session,
                            client_token: String::new(),
                            remote_ip,
                            user_agent,
                            temp_share_valid,
                            sensitive_2fa_verified: false,
                        };
                    }
                    return AuthContext {
                        principal: Principal::anonymous(),
                        user: None,
                        session_token: String::new(),
                        client_token: String::new(),
                        remote_ip,
                        user_agent,
                        temp_share_valid,
                        sensitive_2fa_verified: false,
                    };
                }
            }
        }
    }

    // 3. Client Token (Agent)
    if let Some(token) = auth_header
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Ok(Some(client_uuid)) = lookup_client_uuid_by_token(state, token) {
            return AuthContext {
                principal: Principal::agent(client_uuid),
                user: None,
                session_token: String::new(),
                client_token: token.to_string(),
                remote_ip,
                user_agent,
                temp_share_valid,
                sensitive_2fa_verified: false,
            };
        }
    }

    // 4. Anonymous
    AuthContext {
        principal: Principal::anonymous(),
        user: None,
        session_token: String::new(),
        client_token: String::new(),
        remote_ip,
        user_agent,
        temp_share_valid,
        sensitive_2fa_verified: false,
    }
}

fn lookup_client_uuid_by_token(state: &AppState, token: &str) -> Result<Option<String>, String> {
    state.clients.get_client_uuid_by_token(token)
}

pub async fn identity_middleware(
    State(state): State<Arc<AppState>>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let ctx = resolve_auth_context(&state, req.headers(), peer);
    req.extensions_mut().insert(ctx);
    next.run(req).await
}

const PUBLIC_PATHS: &[&str] = &[
    "/ping",
    "/api/public",
    "/api/login",
    "/api/session/touch",
    "/api/passkeys/",
    "/api/me",
    "/api/oauth",
    "/api/oauth_callback",
    "/api/version",
    "/api/recent",
    "/api/admin",
    "/api/clients/",
    "/api/install",
    "/api/rpc2",
];

pub async fn private_site_middleware(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let auth = req
        .extensions()
        .get::<AuthContext>()
        .cloned()
        .unwrap_or_else(|| AuthContext {
            principal: Principal::anonymous(),
            user: None,
            session_token: String::new(),
            client_token: String::new(),
            remote_ip: String::new(),
            user_agent: String::new(),
            temp_share_valid: false,
            sensitive_2fa_verified: false,
        });

    if auth.role() != ROLE_GUEST {
        return next.run(req).await;
    }

    let path = req.uri().path();
    if !path.starts_with("/api") {
        return next.run(req).await;
    }
    if PUBLIC_PATHS.iter().any(|p| path.starts_with(p)) {
        return next.run(req).await;
    }

    let private_site = state.config.get_bool_no_write(config::PRIVATE_SITE_KEY, false);
    if !private_site {
        return next.run(req).await;
    }
    if auth.temp_share_valid {
        return next.run(req).await;
    }

    respond_error(
        StatusCode::UNAUTHORIZED,
        "Private site is enabled, please login first.",
    )
}

pub async fn api_no_store_middleware(req: Request<Body>, next: Next) -> Response {
    let is_api = req.uri().path().starts_with("/api");
    let mut resp = next.run(req).await;
    if is_api && !resp.headers().contains_key(header::CACHE_CONTROL) {
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
}

pub async fn require_admin_middleware(req: Request<Body>, next: Next) -> Response {
    let role = req
        .extensions()
        .get::<AuthContext>()
        .map(|a| a.role())
        .unwrap_or(ROLE_GUEST);
    if role == ROLE_ADMIN {
        next.run(req).await
    } else {
        respond_error(StatusCode::UNAUTHORIZED, "Unauthorized.")
    }
}

pub async fn require_client_middleware(req: Request<Body>, next: Next) -> Response {
    let role = req
        .extensions()
        .get::<AuthContext>()
        .map(|a| a.role())
        .unwrap_or(ROLE_GUEST);
    if role == ROLE_CLIENT {
        next.run(req).await
    } else {
        respond_error(StatusCode::UNAUTHORIZED, "Unauthorized.")
    }
}

pub async fn reject_api_key_middleware(req: Request<Body>, next: Next) -> Response {
    if let Some(auth) = req.extensions().get::<AuthContext>() {
        if auth.is_api_key() {
            return respond_error(StatusCode::FORBIDDEN, "API keys cannot perform this action");
        }
    }
    next.run(req).await
}

pub fn verify_sensitive_2fa_core(
    state: &AppState,
    user_uuid: &str,
    code: &str,
    is_api_key: bool,
) -> Result<(), String> {
    if is_api_key {
        return Ok(());
    }
    if user_uuid.is_empty() {
        return Err("2FA code is required".to_string());
    }
    let user = state
        .accounts
        .get_user_by_uuid(user_uuid)
        .map_err(|e| e.to_string())?;
    if user.two_factor.is_empty() {
        return Ok(());
    }
    if code.is_empty() {
        return Err("2FA code is required".to_string());
    }
    let valid = state
        .accounts
        .verify_2fa(user_uuid, code)
        .map_err(|e| e.to_string())?;
    if !valid {
        return Err("Invalid 2FA code".to_string());
    }
    Ok(())
}

pub fn extract_2fa_code_from_headers_and_body(headers: &HeaderMap, body: &[u8]) -> String {
    for h in ["x-2fa-code", "x-two-factor-code"] {
        if let Some(v) = headers.get(h).and_then(|val| val.to_str().ok()) {
            if !v.is_empty() {
                return v.to_string();
            }
        }
    }
    if !body.is_empty() {
        if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) {
            for key in ["2fa_code", "two_factor_code", "otp"] {
                if let Some(s) = map.get(key).and_then(Value::as_str) {
                    if !s.is_empty() {
                        return s.to_string();
                    }
                }
            }
        }
    }
    String::new()
}

pub fn extract_passkey_assertion(body: &[u8]) -> Option<(String, Value)> {
    if body.is_empty() {
        return None;
    }
    let Value::Object(map) = serde_json::from_slice::<Value>(body).ok()? else {
        return None;
    };
    let ceremony_id = map
        .get("ceremony_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let credential = map.get("credential").cloned().unwrap_or(Value::Null);
    if ceremony_id.is_empty() && credential.is_null() {
        return None;
    }
    Some((ceremony_id, credential))
}

pub fn verify_sensitive_request(
    state: &AppState,
    auth: &AuthContext,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    body_bytes: &[u8],
) -> Result<(), String> {
    if let Some((ceremony_id, credential)) = extract_passkey_assertion(body_bytes) {
        if auth.is_api_key() {
            Ok(())
        } else if auth.user_uuid().is_empty() {
            Err("2FA code is required".to_string())
        } else {
            match state.accounts.get_user_by_uuid(auth.user_uuid()) {
                Ok(u) if u.two_factor.is_empty() => Ok(()),
                Ok(_) => state.passkey.finish_user_assertion(
                    &state.db,
                    &state.accounts,
                    &state.config,
                    headers,
                    peer,
                    auth.user_uuid(),
                    &ceremony_id,
                    &credential,
                ),
                Err(e) => Err(e.to_string()),
            }
        }
    } else {
        let code = extract_2fa_code_from_headers_and_body(headers, body_bytes);
        verify_sensitive_2fa_core(state, auth.user_uuid(), &code, auth.is_api_key())
    }
}

pub async fn require_sensitive_2fa_middleware(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let (mut parts, body) = req.into_parts();
    let body_bytes = if parts.method != Method::GET {
        match to_bytes(body, 2 << 20).await {
            Ok(b) => b.to_vec(),
            Err(_) => {
                return respond_error(StatusCode::BAD_REQUEST, "Failed to read request body");
            }
        }
    } else {
        Vec::new()
    };

    let auth = parts
        .extensions
        .get::<AuthContext>()
        .cloned()
        .unwrap_or_else(|| AuthContext {
            principal: Principal::anonymous(),
            user: None,
            session_token: String::new(),
            client_token: String::new(),
            remote_ip: String::new(),
            user_agent: String::new(),
            temp_share_valid: false,
            sensitive_2fa_verified: false,
        });

    let peer = parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);

    let check = verify_sensitive_request(&state, &auth, &parts.headers, peer, &body_bytes);

    if let Err(err) = check {
        return respond_error(StatusCode::UNAUTHORIZED, &err);
    }

    let mut updated_auth = auth;
    updated_auth.sensitive_2fa_verified = true;
    parts.extensions.insert(updated_auth);
    let rebuilt = Request::from_parts(parts, Body::from(body_bytes));
    next.run(rebuilt).await
}

#[allow(dead_code)]
fn _unused_json() {
    let _ = json!(null);
}
