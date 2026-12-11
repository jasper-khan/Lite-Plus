use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::database::accounts::{
    AccountError, PASSKEY_OPTIONS_BUCKET, PASSKEY_OPTIONS_MAX_REQUESTS, PASSKEY_THROTTLE_BUCKET,
};
use crate::database::{auditlog, config};
use crate::rpc::ROLE_ADMIN;
use crate::utils::requestscheme;
use crate::web::auth::{
    build_cookie_header, get_cookie, redirect_found, respond_error, respond_success, AuthContext,
};
use crate::web::state::AppState;

const PASSKEY_CONFIRM_COOKIE_SECONDS: i64 = 300;

#[derive(Deserialize)]
struct LoginRequest {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default, rename = "2fa_code")]
    two_fa: String,
}

fn session_cookie(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    value: &str,
    max_age: i64,
) -> HeaderValue {
    let secure = requestscheme::is_https(headers, peer, false);
    build_cookie_header("session_token", value, max_age, secure, true, true)
}

pub async fn login(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
) -> Response {
    if state
        .config
        .get_bool(config::DISABLE_PASSWORD_LOGIN_KEY, false)
    {
        return respond_error(StatusCode::FORBIDDEN, "Password login is disabled");
    }

    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let headers = req.headers().clone();
    let ip = requestscheme::client_ip(&headers, peer);
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    let body = match to_bytes(req.into_body(), 1 << 20).await {
        Ok(b) => b,
        Err(e) => {
            return respond_error(
                StatusCode::BAD_REQUEST,
                &format!("Invalid request body: {e}"),
            );
        }
    };
    let data: LoginRequest = match serde_json::from_slice(&body) {
        Ok(d) => d,
        Err(e) => {
            return respond_error(
                StatusCode::BAD_REQUEST,
                &format!("Invalid request body: {e}"),
            );
        }
    };
    if data.username.is_empty() || data.password.is_empty() {
        return respond_error(
            StatusCode::BAD_REQUEST,
            "Invalid request body: Username and password are required",
        );
    }

    let uuid = match state
        .accounts
        .authenticate_password(&data.username, &data.password, &ip)
    {
        Ok(id) if !id.is_empty() => id,
        Err(AccountError::PasswordBusy) => {
            return respond_error(
                StatusCode::TOO_MANY_REQUESTS,
                &AccountError::PasswordBusy.to_string(),
            );
        }
        _ => {
            return respond_error(StatusCode::UNAUTHORIZED, "Invalid credentials");
        }
    };

    let user = match state.accounts.get_user_by_uuid(&uuid) {
        Ok(u) => u,
        Err(_) => {
            return respond_error(StatusCode::INTERNAL_SERVER_ERROR, "Failed to verify login");
        }
    };

    if !user.two_factor.is_empty() {
        if data.two_fa.trim().is_empty() {
            return respond_error(StatusCode::UNAUTHORIZED, "2FA code is required");
        }
        match state.accounts.verify_2fa(&uuid, &data.two_fa) {
            Ok(true) => {}
            Ok(false) => {
                state.accounts.record_login_failure(&ip, &data.username);
                return respond_error(StatusCode::UNAUTHORIZED, "Invalid credentials");
            }
            Err(_) => {
                return respond_error(StatusCode::INTERNAL_SERVER_ERROR, "Failed to verify login");
            }
        }
    }

    let ttl = state.accounts.session_ttl_seconds();
    let session = match state
        .accounts
        .create_session(&uuid, ttl, &user_agent, &ip, "password")
    {
        Ok(s) => s,
        Err(e) => {
            return respond_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to create session: {e}"),
            );
        }
    };

    state.accounts.clear_login_failures(&ip, &data.username);
    auditlog::event(&state.db, &ip, &uuid, "login", "audit.login_password", None);
    {
        let notifier = Arc::clone(&state.notifier);
        let uname = data.username.clone();
        let ip_c = ip.clone();
        let ua_c = user_agent.clone();
        tokio::spawn(async move {
            notifier.send_login_notification(&uname, "password", &ip_c, &ua_c).await;
        });
    }

    let mut resp = respond_success(json!({}));
    resp.headers_mut()
        .append(header::SET_COOKIE, session_cookie(&headers, peer, &session, ttl));
    resp
}

pub async fn logout(State(state): State<Arc<AppState>>, req: Request<Body>) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let headers = req.headers().clone();
    let ip = requestscheme::client_ip(&headers, peer);

    if let Some(session) = get_cookie(&headers, "session_token") {
        let _ = state.accounts.delete_session(&session);
        state.remotectl.revoke_login(&session);
    }
    auditlog::event(&state.db, &ip, "", "logout", "audit.logout", None);

    let mut resp = redirect_found("/");
    resp.headers_mut()
        .append(header::SET_COOKIE, session_cookie(&headers, peer, "", -1));
    resp
}

pub async fn touch_session(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    if auth.role() != ROLE_ADMIN {
        return respond_error(StatusCode::UNAUTHORIZED, "Unauthorized.");
    }
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let headers = req.headers().clone();
    let Some(session) = get_cookie(&headers, "session_token").filter(|s| !s.is_empty()) else {
        return respond_error(StatusCode::UNAUTHORIZED, "Unauthorized.");
    };
    let ip = requestscheme::client_ip(&headers, peer);
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let (expires, ttl) = match state.accounts.touch_session(&session, ua, &ip) {
        Ok(pair) => pair,
        Err(AccountError::SessionExpired) => {
            return respond_error(StatusCode::UNAUTHORIZED, "Unauthorized.");
        }
        Err(_) => {
            return respond_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to refresh session",
            );
        }
    };

    let now = Utc::now();
    let mut resp = respond_success(json!({
        "server_time": now,
        "expires_at": expires,
        "ttl_seconds": ttl,
    }));
    resp.headers_mut()
        .append(header::SET_COOKIE, session_cookie(&headers, peer, &session, ttl));
    resp
}

pub async fn oauth_start(State(state): State<Arc<AppState>>, req: Request<Body>) -> Response {
    if !state.config.get_bool(config::OAUTH_ENABLED_KEY, false) {
        return (
            StatusCode::FORBIDDEN,
            axum::Json(json!({"status": "error", "error": "OAuth is not enabled"})),
        )
            .into_response();
    }
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let headers = req.headers().clone();
    let callback_url = requestscheme::callback_url(&headers, peer, false);
    let (auth_url, oauth_state) = state.oauth.get_authorization_url(&callback_url).await;
    let secure = requestscheme::is_https(&headers, peer, false);

    let mut resp = redirect_found(&auth_url);
    resp.headers_mut().append(
        header::SET_COOKIE,
        build_cookie_header("oauth_state", &oauth_state, 3600, secure, true, false),
    );
    resp
}

pub async fn oauth_callback(
    State(state): State<Arc<AppState>>,
    Query(query): Query<HashMap<String, String>>,
    req: Request<Body>,
) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let headers = req.headers().clone();
    let secure = requestscheme::is_https(&headers, peer, false);
    let ip = requestscheme::client_ip(&headers, peer);
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    let cookie_state = get_cookie(&headers, "oauth_state").unwrap_or_default();
    let clear_oauth_state = build_cookie_header("oauth_state", "", -1, secure, true, false);

    let query_state = query.get("state").map(String::as_str).unwrap_or("");
    if cookie_state.is_empty() || cookie_state != query_state {
        let mut resp = (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({"status": "error", "error": "Invalid state"})),
        )
            .into_response();
        resp.headers_mut()
            .append(header::SET_COOKIE, clear_oauth_state);
        return resp;
    }

    let callback_url = requestscheme::callback_url(&headers, peer, false);
    let binding_cookie = get_cookie(&headers, "binding_external_account").unwrap_or_default();
    let confirm_cookie = get_cookie(&headers, "passkey_confirm_account").unwrap_or_default();

    let (provider_name, user_id) = match state
        .oauth
        .on_callback(&cookie_state, &query, &callback_url)
        .await
    {
        Ok(pair) => pair,
        Err(err) => {
            if !binding_cookie.is_empty() {
                let mut resp = redirect_oauth_account_error("oauth_error");
                resp.headers_mut()
                    .append(header::SET_COOKIE, clear_oauth_state);
                return resp;
            }
            if !confirm_cookie.is_empty() {
                let mut resp = redirect_passkey_confirm_error("passkey_confirm_failed");
                resp.headers_mut()
                    .append(header::SET_COOKIE, clear_oauth_state);
                return resp;
            }
            let mut resp = (
                StatusCode::INTERNAL_SERVER_ERROR,
                axum::Json(json!({
                    "status": "error",
                    "error": format!("Failed to get user info: {err}"),
                })),
            )
                .into_response();
            resp.headers_mut()
                .append(header::SET_COOKIE, clear_oauth_state);
            return resp;
        }
    };

    let sso_id = format!("{provider_name}_{user_id}");

    // 1. Bind external account flow
    let clear_binding =
        build_cookie_header("binding_external_account", "", -1, secure, true, false);
    if !binding_cookie.is_empty() {
        let session = get_cookie(&headers, "session_token").unwrap_or_default();
        let Ok(user) = state.accounts.get_user_by_session(&session) else {
            let mut resp = redirect_oauth_account_error("bind_failed");
            resp.headers_mut()
                .append(header::SET_COOKIE, clear_oauth_state);
            resp.headers_mut()
                .append(header::SET_COOKIE, clear_binding);
            return resp;
        };
        if user.uuid != binding_cookie
            || state
                .accounts
                .bind_external_account(&user.uuid, &sso_id)
                .is_err()
        {
            let mut resp = redirect_oauth_account_error("bind_failed");
            resp.headers_mut()
                .append(header::SET_COOKIE, clear_oauth_state);
            resp.headers_mut()
                .append(header::SET_COOKIE, clear_binding);
            return resp;
        }
        auditlog::event(&state.db, &ip, &user.uuid, "login", "audit.sso_bind", None);
        let mut resp = redirect_found("/admin/settings/account-security?tab=github");
        resp.headers_mut()
            .append(header::SET_COOKIE, clear_oauth_state);
        resp.headers_mut()
            .append(header::SET_COOKIE, clear_binding);
        return resp;
    }

    // 2. Passkey SSO confirmation flow
    let clear_confirm =
        build_cookie_header("passkey_confirm_account", "", -1, secure, true, false);
    if !confirm_cookie.is_empty() {
        let session = get_cookie(&headers, "session_token").unwrap_or_default();
        let user_res = state.accounts.get_user_by_session(&session);
        let (session_uuid, bound_sso) = match &user_res {
            Ok(u) => (u.uuid.as_str(), u.sso_id.as_str()),
            Err(_) => ("", ""),
        };
        if let Some(err_code) =
            passkey_sso_confirm_error(session_uuid, &confirm_cookie, bound_sso, &sso_id)
        {
            let mut resp = redirect_passkey_confirm_error(err_code);
            resp.headers_mut()
                .append(header::SET_COOKIE, clear_oauth_state);
            resp.headers_mut()
                .append(header::SET_COOKIE, clear_binding);
            return resp;
        }
        let user = user_res.unwrap();
        let token = state.passkey.put_confirm_grant(&user.uuid);
        auditlog::event(&state.db, &ip, &user.uuid, "info", "audit.sso_passkey", None);
        let mut resp = redirect_found(
            "/admin/settings/account-security?tab=passkeys&passkey_confirm=ok",
        );
        resp.headers_mut()
            .append(header::SET_COOKIE, clear_oauth_state);
        resp.headers_mut()
            .append(header::SET_COOKIE, clear_binding);
        resp.headers_mut()
            .append(header::SET_COOKIE, clear_confirm);
        resp.headers_mut().append(
            header::SET_COOKIE,
            build_cookie_header(
                "passkey_confirm_ok",
                &token,
                PASSKEY_CONFIRM_COOKIE_SECONDS,
                secure,
                true,
                false,
            ),
        );
        return resp;
    }

    // 3. Normal OAuth login flow
    let user = match state.accounts.get_user_by_sso(&sso_id) {
        Ok(u) => u,
        Err(_) => {
            let mut resp = (
                StatusCode::UNAUTHORIZED,
                axum::Json(json!({
                    "status": "error",
                    "message": "please log in and bind your external account first.",
                })),
            )
                .into_response();
            resp.headers_mut()
                .append(header::SET_COOKIE, clear_oauth_state);
            resp.headers_mut()
                .append(header::SET_COOKIE, clear_binding);
            resp.headers_mut()
                .append(header::SET_COOKIE, clear_confirm);
            return resp;
        }
    };

    let ttl = state.accounts.session_ttl_seconds();
    let session = match state
        .accounts
        .create_session(&user.uuid, ttl, &ua, &ip, "oauth")
    {
        Ok(s) => s,
        Err(e) => {
            let mut resp = (
                StatusCode::INTERNAL_SERVER_ERROR,
                axum::Json(json!({"status": "error", "message": e.to_string()})),
            )
                .into_response();
            resp.headers_mut()
                .append(header::SET_COOKIE, clear_oauth_state);
            return resp;
        }
    };

    auditlog::event(&state.db, &ip, &user.uuid, "login", "audit.login_oauth", None);
    {
        let notifier = Arc::clone(&state.notifier);
        let uname = user.username.clone();
        let ip_c = ip.clone();
        let ua_c = ua.clone();
        tokio::spawn(async move {
            notifier.send_login_notification(&uname, "oauth", &ip_c, &ua_c).await;
        });
    }
    let mut resp = redirect_found("/admin");
    resp.headers_mut()
        .append(header::SET_COOKIE, clear_oauth_state);
    resp.headers_mut()
        .append(header::SET_COOKIE, clear_binding);
    resp.headers_mut()
        .append(header::SET_COOKIE, clear_confirm);
    resp.headers_mut()
        .append(header::SET_COOKIE, session_cookie(&headers, peer, &session, ttl));
    resp
}

fn redirect_oauth_account_error(code: &str) -> Response {
    let safe = match code {
        "bind_failed" | "oauth_denied" | "oauth_error" => code,
        _ => "oauth_error",
    };
    let enc = utf8_percent_encode(safe, NON_ALPHANUMERIC);
    redirect_found(&format!(
        "/admin/settings/account-security?tab=github&oauth_error={enc}"
    ))
}

fn passkey_sso_confirm_error(
    session_uuid: &str,
    cookie_uuid: &str,
    bound_sso: &str,
    callback_sso: &str,
) -> Option<&'static str> {
    if session_uuid.is_empty() || cookie_uuid.is_empty() || session_uuid != cookie_uuid {
        return Some("passkey_confirm_failed");
    }
    if bound_sso.is_empty() || bound_sso != callback_sso {
        return Some("passkey_confirm_mismatch");
    }
    None
}

fn redirect_passkey_confirm_error(code: &str) -> Response {
    let safe = match code {
        "passkey_confirm_failed" | "passkey_confirm_mismatch" => code,
        _ => "passkey_confirm_failed",
    };
    let enc = utf8_percent_encode(safe, NON_ALPHANUMERIC);
    let mut resp = redirect_found(&format!(
        "/admin/settings/account-security?tab=passkeys&oauth_error={enc}"
    ));
    resp.headers_mut().append(
        header::SET_COOKIE,
        build_cookie_header("passkey_confirm_account", "", -1, false, true, false),
    );
    resp.headers_mut().append(
        header::SET_COOKIE,
        build_cookie_header("passkey_confirm_ok", "", -1, false, true, false),
    );
    resp
}

pub async fn passkey_login_options(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let headers = req.headers().clone();
    let ip = requestscheme::client_ip(&headers, peer);

    if state.accounts.login_throttled(&ip, PASSKEY_THROTTLE_BUCKET)
        || state.accounts.login_request_throttled(
            &ip,
            PASSKEY_OPTIONS_BUCKET,
            PASSKEY_OPTIONS_MAX_REQUESTS,
        )
    {
        return respond_error(
            StatusCode::TOO_MANY_REQUESTS,
            &AccountError::PasswordBusy.to_string(),
        );
    }

    state
        .accounts
        .record_login_failure(&ip, PASSKEY_OPTIONS_BUCKET);

    let (ceremony_id, public_key) =
        state
            .passkey
            .begin_discoverable_login(&state.config, &headers, peer);
    respond_success(json!({
        "ceremony_id": ceremony_id,
        "publicKey": public_key,
    }))
}

#[derive(Deserialize)]
struct PasskeyVerifyRequest {
    #[serde(default)]
    ceremony_id: String,
    #[serde(default)]
    credential: Value,
}

pub async fn passkey_login_verify(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let headers = req.headers().clone();
    let ip = requestscheme::client_ip(&headers, peer);
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    if state.accounts.login_throttled(&ip, PASSKEY_THROTTLE_BUCKET) {
        return respond_error(
            StatusCode::TOO_MANY_REQUESTS,
            &AccountError::PasswordBusy.to_string(),
        );
    }

    let body = match to_bytes(req.into_body(), 1 << 20).await {
        Ok(b) => b,
        Err(_) => {
            state
                .accounts
                .record_login_failure(&ip, PASSKEY_THROTTLE_BUCKET);
            return respond_error(StatusCode::BAD_REQUEST, "Invalid request body");
        }
    };
    let parsed = match serde_json::from_slice::<PasskeyVerifyRequest>(&body) {
        Ok(v) if !v.ceremony_id.is_empty() && !v.credential.is_null() => v,
        _ => {
            state
                .accounts
                .record_login_failure(&ip, PASSKEY_THROTTLE_BUCKET);
            return respond_error(StatusCode::BAD_REQUEST, "Invalid request body");
        }
    };

    let user_uuid = match state
        .passkey
        .finish_login_assertion(&state.db, &parsed.ceremony_id, &parsed.credential)
    {
        Ok(uid) => uid,
        Err(err) => {
            state
                .accounts
                .record_login_failure(&ip, PASSKEY_THROTTLE_BUCKET);
            if err == "Passkey login expired" {
                return respond_error(StatusCode::BAD_REQUEST, "Passkey login expired");
            }
            return respond_error(StatusCode::UNAUTHORIZED, "Invalid credentials");
        }
    };

    let ttl = state.accounts.session_ttl_seconds();
    let session = match state
        .accounts
        .create_session(&user_uuid, ttl, &ua, &ip, "passkey")
    {
        Ok(s) => s,
        Err(e) => {
            return respond_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to create session: {e}"),
            );
        }
    };

    state
        .accounts
        .clear_login_failures(&ip, PASSKEY_THROTTLE_BUCKET);
    state
        .accounts
        .clear_login_failures(&ip, PASSKEY_OPTIONS_BUCKET);
    auditlog::event(
        &state.db,
        &ip,
        &user_uuid,
        "login",
        "audit.login_passkey",
        None,
    );
    {
        let uname = state
            .accounts
            .get_user_by_uuid(&user_uuid)
            .ok()
            .map(|u| u.username)
            .unwrap_or_else(|| user_uuid.clone());
        let notifier = Arc::clone(&state.notifier);
        let ip_c = ip.clone();
        let ua_c = ua.clone();
        tokio::spawn(async move {
            notifier.send_login_notification(&uname, "passkey", &ip_c, &ua_c).await;
        });
    }

    let mut resp = respond_success(json!({}));
    resp.headers_mut()
        .append(header::SET_COOKIE, session_cookie(&headers, peer, &session, ttl));
    resp
}
