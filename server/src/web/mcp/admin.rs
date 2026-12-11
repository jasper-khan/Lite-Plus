use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use axum::body::{to_bytes, Body};
use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::{HeaderMap, Method, Request, StatusCode, Uri};
use axum::response::Response;
use chrono::{DateTime, Utc};
use regex::Regex;
use rusqlite::params;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::database::accounts::session_lookup_key;
use crate::database::auditlog;
use crate::database::config;
use crate::database::dbcore::{parse_db_time, parse_db_time_opt};
use crate::database::models::{McpAuthorizationRequest, McpLease, McpOperation};
use crate::rpc::PrincipalType;
use crate::utils::httpsserver::DirectTlsMarker;
use crate::web::auth::{get_cookie, respond_error, respond_success, AuthContext};
use crate::web::remote::{agent_remote_allowed, remote_management_enabled};
use crate::web::remotectl::RemoteCtlError;
use crate::web::security;
use crate::web::state::AppState;

use super::oauth::{authorization_request_ready, url_with_code, url_with_error};
use super::store::{
    admin_history_cutoff, agent_supports_mcp, scan_auth_request, AUTH_REQ_COLUMNS,
};
use super::{
    authorization_policy, compact_strings, encode_target_uuids, first_non_empty,
    instance_resource, new_id, normalize_settings, parse_duration_minutes, parse_target_uuids,
    validate_lease_duration, McpService, ADMIN_OUTPUT_PREVIEW_MAX, ERR_AGENT_UNSUPPORTED,
    ERR_LEASE_INACTIVE, ERR_MCP_DISABLED, HARD_MAX_DURATION_MINUTES, MAX_ACTIVE_LEASES,
    MAX_ACTIVE_LEASES_PER_USER, MAX_CONCURRENCY_CAP, MIN_DURATION_MINUTES, MODE_FULL,
    POLICY_VERSION, REASON_REVOKED, STATUS_ACTIVE, STATUS_EXPIRED, STATUS_PENDING,
};

fn require_admin_session(
    method: &Method,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    auth: &AuthContext,
) -> Result<String, Response> {
    if !security::remote_origin_allowed(method, headers, peer) {
        return Err(respond_error(
            StatusCode::FORBIDDEN,
            "Remote origin is not allowed",
        ));
    }
    if auth.is_api_key() {
        return Err(respond_error(
            StatusCode::FORBIDDEN,
            &RemoteCtlError::ApiKeyForbidden.to_string(),
        ));
    }
    if auth.principal.kind != PrincipalType::User {
        return Err(respond_error(
            StatusCode::FORBIDDEN,
            "MCP administration requires an administrator session",
        ));
    }
    let Some(login_session) = get_cookie(headers, "session_token").filter(|s| !s.is_empty()) else {
        return Err(respond_error(
            StatusCode::FORBIDDEN,
            "MCP administration requires an administrator session",
        ));
    };
    Ok(login_session)
}

#[derive(Deserialize, Default)]
struct AdminReauthorization {
    #[serde(default)]
    password: String,
    #[serde(default)]
    otp: String,
    #[serde(default, rename = "2fa_code")]
    two_fa: String,
    #[serde(default)]
    ceremony_id: String,
    #[serde(default)]
    credential: Value,
}

fn reauthorize_admin(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    auth: &AuthContext,
    body: &AdminReauthorization,
) -> Result<(), Response> {
    let otp = first_non_empty(&[&body.otp, &body.two_fa]);
    let res = if !body.credential.is_null() || !body.ceremony_id.is_empty() {
        state
            .remotectl
            .reauthorize_passkey(auth.user_uuid(), &auth.remote_ip, || {
                state.passkey.finish_user_assertion(
                    &state.db,
                    &state.accounts,
                    &state.config,
                    headers,
                    peer,
                    auth.user_uuid(),
                    &body.ceremony_id,
                    &body.credential,
                )
            })
    } else {
        state
            .remotectl
            .reauthorize(auth.user_uuid(), &body.password, otp, &auth.remote_ip)
    };
    if let Err(err) = res {
        let status = if err.is_rate_limited() || err.is_password_busy() {
            StatusCode::TOO_MANY_REQUESTS
        } else {
            StatusCode::FORBIDDEN
        };
        return Err(respond_error(status, &err.to_string()));
    }
    Ok(())
}

fn settings_response(
    state: &AppState,
    headers: &HeaderMap,
    uri: &Uri,
    peer: Option<SocketAddr>,
    direct_tls: bool,
) -> Response {
    let settings = state.mcp.site_duration_settings();
    respond_success(json!({
        "allow_mcp": state.mcp.mcp_enabled(),
        "allow_remote_management": remote_management_enabled(&state.config),
        "mcp_default_duration_minutes": settings.default_minutes,
        "mcp_max_duration_minutes": settings.max_minutes,
        "mcp_max_concurrency": settings.max_concurrency,
        "endpoint": instance_resource(headers, uri, peer, direct_tls),
        "hard_max_duration_minutes": HARD_MAX_DURATION_MINUTES,
        "min_duration_minutes": MIN_DURATION_MINUTES,
    }))
}

pub async fn get_settings(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let direct_tls = req.extensions().get::<DirectTlsMarker>().is_some();
    if let Err(resp) = require_admin_session(req.method(), req.headers(), peer, &auth) {
        return resp;
    }
    settings_response(&state, req.headers(), req.uri(), peer, direct_tls)
}

#[derive(Deserialize)]
struct SaveSettingsBody {
    allow_mcp: Option<bool>,
    mcp_default_duration_minutes: Option<Value>,
    mcp_max_duration_minutes: Option<Value>,
    mcp_max_concurrency: Option<Value>,
}

pub async fn save_settings(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let direct_tls = req.extensions().get::<DirectTlsMarker>().is_some();
    let headers = req.headers().clone();
    let uri = req.uri().clone();
    if let Err(resp) = require_admin_session(req.method(), &headers, peer, &auth) {
        return resp;
    }
    let body_bytes = to_bytes(req.into_body(), 1 << 20).await.unwrap_or_default();
    let body: SaveSettingsBody = match serde_json::from_slice(&body_bytes) {
        Ok(b) => b,
        Err(_) => return respond_error(StatusCode::BAD_REQUEST, "invalid settings"),
    };

    let current = state.mcp.site_duration_settings();
    let mut default_minutes = current.default_minutes;
    let mut max_minutes = current.max_minutes;
    let mut concurrency = current.max_concurrency;

    if let Some(raw) = body.mcp_default_duration_minutes.as_ref().filter(|v| !v.is_null()) {
        match parse_duration_minutes(Some(raw)) {
            Ok(v) => default_minutes = v,
            Err(e) => return respond_error(StatusCode::BAD_REQUEST, e),
        }
    }
    if let Some(raw) = body.mcp_max_duration_minutes.as_ref().filter(|v| !v.is_null()) {
        match parse_duration_minutes(Some(raw)) {
            Ok(v) => max_minutes = v,
            Err(e) => return respond_error(StatusCode::BAD_REQUEST, e),
        }
    }
    if let Some(raw) = body.mcp_max_concurrency.as_ref().filter(|v| !v.is_null()) {
        let parsed = match raw {
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Ok(i as i32)
                } else if let Some(f) = n.as_f64().filter(|f| f.is_finite() && f.fract() == 0.0) {
                    Ok(f as i32)
                } else {
                    Err("MCP concurrency must be between 1 and 16")
                }
            }
            Value::String(_) => {
                parse_duration_minutes(Some(raw)).map_err(|_| "MCP concurrency must be between 1 and 16")
            }
            _ => Err("MCP concurrency must be between 1 and 16"),
        };
        match parsed {
            Ok(c) if (1..=MAX_CONCURRENCY_CAP).contains(&c) => concurrency = c,
            _ => {
                return respond_error(
                    StatusCode::BAD_REQUEST,
                    "MCP concurrency must be between 1 and 16",
                );
            }
        }
    }

    let normalized = match normalize_settings(default_minutes, max_minutes, concurrency) {
        Ok(n) => n,
        Err(_) => {
            return respond_error(
                StatusCode::BAD_REQUEST,
                "default duration must be between 1 minute and the site maximum",
            );
        }
    };

    let previous_mcp = state.mcp.mcp_enabled();
    let mut updates = Map::new();
    updates.insert(
        config::MCP_DEFAULT_DURATION_MIN_KEY.to_string(),
        json!(normalized.default_minutes),
    );
    updates.insert(
        config::MCP_MAX_DURATION_MIN_KEY.to_string(),
        json!(normalized.max_minutes),
    );
    updates.insert(
        config::MCP_MAX_CONCURRENCY_KEY.to_string(),
        json!(normalized.max_concurrency),
    );
    if let Some(allow) = body.allow_mcp {
        updates.insert(config::ALLOW_MCP_KEY.to_string(), json!(allow));
    }
    if let Err(err) = state.config.set_many(&updates) {
        return respond_error(StatusCode::INTERNAL_SERVER_ERROR, &err);
    }
    if body.allow_mcp == Some(false) && previous_mcp {
        state.mcp.drain_mcp_delivery();
    }
    settings_response(&state, &headers, &uri, peer, direct_tls)
}

pub async fn list_authorization_requests(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    if let Err(resp) = require_admin_session(req.method(), req.headers(), peer, &auth) {
        return resp;
    }
    let rows = match state.mcp.pending_authorization_requests(Utc::now(), 20) {
        Ok(r) => r,
        Err(err) => return respond_error(StatusCode::INTERNAL_SERVER_ERROR, &err),
    };
    let items: Vec<Value> = rows
        .iter()
        .map(|req| authorization_request_json(&state.mcp, req))
        .collect();
    respond_success(json!({ "requests": items }))
}

pub async fn get_authorization_request(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    req: Request<Body>,
) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    if let Err(resp) = require_admin_session(req.method(), req.headers(), peer, &auth) {
        return resp;
    }
    let ar = match state.mcp.load_auth_request(&id) {
        Ok(Some(r)) => r,
        _ => return respond_error(StatusCode::NOT_FOUND, "authorization request not found"),
    };
    respond_success(authorization_request_json(&state.mcp, &ar))
}

fn authorization_request_json(mcp: &McpService, req: &McpAuthorizationRequest) -> Value {
    let client_name = mcp
        .load_client(&req.client_id)
        .ok()
        .flatten()
        .map(|c| c.client_name)
        .unwrap_or_default();
    json!({
        "id": req.id,
        "status": req.status,
        "client_id": req.client_id,
        "client_name": client_name,
        "redirect_uri": req.redirect_uri,
        "scope": req.scope,
        "resource": req.resource,
        "ready": authorization_request_ready(req),
        "expires_at": req.expires_at,
    })
}

#[derive(Deserialize)]
struct ApproveBody {
    #[serde(flatten)]
    reauth: AdminReauthorization,
    #[serde(default)]
    target_uuids: Vec<String>,
    #[serde(default)]
    all_nodes: bool,
    #[serde(default)]
    duration_minutes: Option<Value>,
    #[serde(default)]
    long_term: Option<bool>,
    #[serde(default)]
    note: String,
}

pub async fn approve_authorization(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    req: Request<Body>,
) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let headers = req.headers().clone();
    let login_session = match require_admin_session(req.method(), &headers, peer, &auth) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let ar = match state.mcp.load_auth_request(&id) {
        Ok(Some(r)) if r.status == STATUS_PENDING && r.expires_at > Utc::now() => r,
        _ => return respond_error(StatusCode::NOT_FOUND, "authorization request not found"),
    };
    if !authorization_request_ready(&ar) {
        return respond_error(StatusCode::CONFLICT, "authorization request is not ready");
    }

    let body_bytes = to_bytes(req.into_body(), 1 << 20).await.unwrap_or_default();
    let body: ApproveBody = match serde_json::from_slice(&body_bytes) {
        Ok(b) => b,
        Err(_) => return respond_error(StatusCode::BAD_REQUEST, "invalid authorization request"),
    };
    if let Err(resp) = reauthorize_admin(&state, &headers, peer, &auth, &body.reauth) {
        return resp;
    }
    if !state.mcp.mcp_enabled() || !remote_management_enabled(&state.config) {
        return respond_error(StatusCode::CONFLICT, ERR_MCP_DISABLED);
    }

    let settings = state.mcp.site_duration_settings();
    let minutes = match parse_duration_minutes(body.duration_minutes.as_ref()) {
        Ok(m) => match validate_lease_duration(m, settings.max_minutes) {
            Ok(v) => v,
            Err(e) => return respond_error(StatusCode::BAD_REQUEST, &e),
        },
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, e),
    };
    let targets = match state.mcp.validate_target_selection(body.all_nodes, &body.target_uuids) {
        Ok(t) => t,
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, &e),
    };

    if let Err(err) = state.mcp.expire_unredeemed_approvals(Utc::now()) {
        return respond_error(StatusCode::INTERNAL_SERVER_ERROR, &err);
    }
    let (global, user) = match state.mcp.count_active_leases(auth.user_uuid()) {
        Ok(counts) => counts,
        Err(err) => return respond_error(StatusCode::INTERNAL_SERVER_ERROR, &err),
    };
    if global >= MAX_ACTIVE_LEASES || user >= MAX_ACTIVE_LEASES_PER_USER {
        return respond_error(
            StatusCode::TOO_MANY_REQUESTS,
            "too many active MCP authorizations",
        );
    }

    let now = Utc::now();
    let (long_term, expires_at) = match authorization_policy(body.long_term, now, minutes) {
        Ok(p) => p,
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, e),
    };
    let lease = McpLease {
        id: new_id("ls_"),
        owner_user_uuid: auth.user_uuid().to_string(),
        owner_login_session_hash: session_lookup_key(&login_session),
        oauth_client_id: ar.client_id.clone(),
        authorization_request_id: ar.id.clone(),
        token_family_id: new_id("tf_"),
        target_uuids: encode_target_uuids(&targets),
        all_nodes: body.all_nodes,
        mode: MODE_FULL.to_string(),
        note: body.note.trim().to_string(),
        max_concurrency: settings.max_concurrency,
        status: STATUS_ACTIVE.to_string(),
        policy_version: POLICY_VERSION,
        long_term,
        revocation_reason: String::new(),
        created_at: now,
        expires_at,
        revoked_at: None,
    };
    if let Err(err) = state.mcp.insert_lease(&lease) {
        return respond_error(StatusCode::INTERNAL_SERVER_ERROR, &err);
    }
    let code = match state.mcp.issue_authorization_code(&lease, &ar, now) {
        Ok(c) => c,
        Err(err) => return respond_error(StatusCode::INTERNAL_SERVER_ERROR, &err),
    };
    let _ = state.db.with_conn(|conn| {
        conn.execute(
            "UPDATE mcp_authorization_requests SET status = ?1, owner_user_uuid = ?2 WHERE id = ?3",
            params![STATUS_ACTIVE, auth.user_uuid(), ar.id],
        )?;
        Ok(())
    });

    let redirect = url_with_code(&ar.redirect_uri, &code, &ar.state).unwrap_or_default();
    let approve_key = if lease.long_term {
        "audit.mcp_approve_long"
    } else {
        "audit.mcp_approve"
    };
    let exp_rfc = lease.expires_at.to_rfc3339();
    auditlog::event_pairs(
        &state.db,
        &auth.remote_ip,
        auth.user_uuid(),
        "warn",
        approve_key,
        &[("id", &lease.id), ("expires_at", &exp_rfc)],
    );
    respond_success(json!({
        "lease_id": lease.id,
        "expires_at": lease.expires_at,
        "redirect_uri": redirect,
    }))
}

pub async fn deny_authorization(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    req: Request<Body>,
) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let login_session = match require_admin_session(req.method(), req.headers(), peer, &auth) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let ar = match state.mcp.load_auth_request(&id) {
        Ok(Some(r)) if r.status == STATUS_PENDING && r.expires_at > Utc::now() => r,
        _ => return respond_error(StatusCode::NOT_FOUND, "authorization request not found"),
    };
    let now = Utc::now();
    let lease = match state.mcp.record_denied_authorization(
        &ar,
        auth.user_uuid(),
        &session_lookup_key(&login_session),
        now,
    ) {
        Ok(l) => l,
        Err(err) => return respond_error(StatusCode::INTERNAL_SERVER_ERROR, &err),
    };
    let redirect = url_with_error(&ar.redirect_uri, "access_denied", &ar.state).unwrap_or_default();
    auditlog::event_pairs(
        &state.db,
        &auth.remote_ip,
        auth.user_uuid(),
        "warn",
        "audit.mcp_deny",
        &[("id", &lease.id)],
    );
    respond_success(json!({
        "lease_id": lease.id,
        "redirect_uri": redirect,
    }))
}

pub async fn purge_history(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    if let Err(resp) = require_admin_session(req.method(), req.headers(), peer, &auth) {
        return resp;
    }
    match state.mcp.purge_inactive_history(Utc::now()) {
        Ok(deleted) => respond_success(json!({ "deleted": deleted })),
        Err(err) => respond_error(StatusCode::INTERNAL_SERVER_ERROR, &err),
    }
}

pub async fn list_leases(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    if let Err(resp) = require_admin_session(req.method(), req.headers(), peer, &auth) {
        return resp;
    }
    let now = Utc::now();
    let leases = match state.mcp.visible_admin_leases(now) {
        Ok(l) => l,
        Err(err) => return respond_error(StatusCode::INTERNAL_SERVER_ERROR, &err),
    };
    let mut items = Vec::with_capacity(leases.len());
    for mut lease in leases {
        if lease.status == STATUS_ACTIVE && lease.expires_at <= now {
            lease.status = STATUS_EXPIRED.to_string();
        }
        let client_name = state
            .mcp
            .load_client(&lease.oauth_client_id)
            .ok()
            .flatten()
            .map(|c| c.client_name)
            .unwrap_or_default();
        let owner_name = state
            .accounts
            .get_user_by_uuid(&lease.owner_user_uuid)
            .map(|u| u.username)
            .unwrap_or_default();
        items.push(json!({
            "id": lease.id,
            "status": lease.status,
            "client_id": lease.oauth_client_id,
            "client_name": client_name,
            "owner_username": owner_name,
            "note": lease.note,
            "mode": lease.mode,
            "target_uuids": parse_target_uuids(&lease.target_uuids),
            "all_nodes": lease.all_nodes,
            "created_at": lease.created_at,
            "expires_at": lease.expires_at,
            "long_term": lease.long_term,
            "revoked_at": lease.revoked_at,
            "max_concurrency": lease.max_concurrency,
            "running": state.mcp.running_operation_count(&lease.id),
        }));
    }
    respond_success(json!({ "leases": items }))
}

fn single_lease_response(state: &AppState, id: &str) -> Response {
    let lease = match state.mcp.get_lease_by_id(id) {
        Ok(Some(l)) => l,
        _ => return respond_error(StatusCode::NOT_FOUND, "authorization not found"),
    };
    let client_name = state
        .mcp
        .load_client(&lease.oauth_client_id)
        .ok()
        .flatten()
        .map(|c| c.client_name)
        .unwrap_or_default();
    respond_success(json!({
        "id": lease.id,
        "status": lease.status,
        "client_name": client_name,
        "note": lease.note,
        "target_uuids": parse_target_uuids(&lease.target_uuids),
        "all_nodes": lease.all_nodes,
        "created_at": lease.created_at,
        "expires_at": lease.expires_at,
        "long_term": lease.long_term,
        "max_concurrency": lease.max_concurrency,
        "running": state.mcp.running_operation_count(&lease.id),
    }))
}

pub async fn get_lease(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    req: Request<Body>,
) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    if let Err(resp) = require_admin_session(req.method(), req.headers(), peer, &auth) {
        return resp;
    }
    single_lease_response(&state, &id)
}

#[derive(Deserialize)]
struct UpdateLeaseBody {
    #[serde(flatten)]
    reauth: AdminReauthorization,
    target_uuids: Option<Vec<String>>,
    all_nodes: Option<bool>,
    duration_minutes: Option<Value>,
    long_term: Option<bool>,
    note: Option<String>,
}

pub async fn update_lease(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    req: Request<Body>,
) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let headers = req.headers().clone();
    let login_session = match require_admin_session(req.method(), &headers, peer, &auth) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let existing = match state.mcp.get_lease_by_id(&id) {
        Ok(Some(l)) => l,
        _ => return respond_error(StatusCode::NOT_FOUND, "authorization not found"),
    };
    if existing.owner_user_uuid != auth.user_uuid() {
        return respond_error(
            StatusCode::FORBIDDEN,
            "only the authorization owner can edit it",
        );
    }

    let body_bytes = to_bytes(req.into_body(), 1 << 20).await.unwrap_or_default();
    let body: UpdateLeaseBody = match serde_json::from_slice(&body_bytes) {
        Ok(b) => b,
        Err(_) => return respond_error(StatusCode::BAD_REQUEST, "invalid authorization policy"),
    };
    if let Err(resp) = reauthorize_admin(&state, &headers, peer, &auth, &body.reauth) {
        return resp;
    }
    if !state.mcp.mcp_enabled() || !remote_management_enabled(&state.config) {
        return respond_error(StatusCode::CONFLICT, ERR_MCP_DISABLED);
    }

    let now = Utc::now();
    let lease = match state.mcp.load_live_lease(&existing.id, now) {
        Ok(l) => l,
        Err(_) => {
            return respond_error(
                StatusCode::CONFLICT,
                "only active authorizations can be edited",
            );
        }
    };
    let before = lease.clone();
    let mut edited = match state.mcp.apply_lease_edit(
        lease,
        LeaseEditRequest {
            target_uuids: body.target_uuids,
            all_nodes: body.all_nodes,
            duration_minutes: body.duration_minutes.filter(|v| !v.is_null()),
            long_term: body.long_term,
            note: body.note,
        },
        now,
    ) {
        Ok(l) => l,
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, &e),
    };
    edited.owner_login_session_hash = session_lookup_key(&login_session);
    let interrupt = lease_work_must_stop(&before, &edited);

    let mut save_err: Option<String> = None;
    state.agent_hub.drain_remote_delivery(|| {
        if let Err(e) = state.mcp.save_lease_policy(&edited, Utc::now()) {
            save_err = Some(e);
            return Vec::new();
        }
        if !interrupt {
            return Vec::new();
        }
        // Do not send agent.mcp.revoke: agents remember revoked lease IDs,
        // which would also block future work under the edited policy.
        let removed = state.agent_hub.remove_mcp_work_events_by_lease_id(&edited.id);
        state.mcp.stop_lease_operations(&edited.id, false);
        removed
    });

    if let Some(err) = save_err {
        let status = if err == ERR_LEASE_INACTIVE {
            StatusCode::CONFLICT
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        };
        return respond_error(status, &err);
    }

    let all_str = edited.all_nodes.to_string();
    let long_str = edited.long_term.to_string();
    let exp_str = edited.expires_at.to_rfc3339();
    auditlog::event_pairs(
        &state.db,
        &auth.remote_ip,
        auth.user_uuid(),
        "warn",
        "audit.mcp_update",
        &[
            ("id", &edited.id),
            ("all_nodes", &all_str),
            ("targets", &edited.target_uuids),
            ("long_term", &long_str),
            ("expires_at", &exp_str),
        ],
    );
    single_lease_response(&state, &id)
}

pub async fn revoke_lease(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    req: Request<Body>,
) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    if let Err(resp) = require_admin_session(req.method(), req.headers(), peer, &auth) {
        return resp;
    }
    let lease = match state.mcp.get_lease_by_id(&id) {
        Ok(Some(l)) => l,
        _ => return respond_error(StatusCode::NOT_FOUND, "authorization not found"),
    };
    let _ = state.mcp.revoke_family(&lease.token_family_id, REASON_REVOKED);
    respond_success(json!({ "revoked": true }))
}

pub async fn revoke_all_leases(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    if let Err(resp) = require_admin_session(req.method(), req.headers(), peer, &auth) {
        return resp;
    }
    state.mcp.drain_mcp_delivery();
    respond_success(json!({ "revoked": true }))
}

#[derive(Deserialize, Default)]
pub struct ListOperationsQuery {
    #[serde(default)]
    lease_id: String,
    #[serde(default)]
    agent_uuid: String,
}

pub async fn list_operations(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<ListOperationsQuery>,
    req: Request<Body>,
) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    if let Err(resp) = require_admin_session(req.method(), req.headers(), peer, &auth) {
        return resp;
    }
    state.mcp.maybe_compact_operation_outputs();
    let cutoff = admin_history_cutoff(Utc::now());
    let lease_filter = query.lease_id.trim().to_string();
    let agent_filter = query.agent_uuid.trim().to_string();

    let ops: Vec<McpOperation> = state
        .db
        .with_conn(|conn| {
            let mut sql = format!(
                "SELECT id, lease_id, agent_uuid, tool_name, state, exit_code, COALESCE(truncated, 0),
                        substr(output, 1, {ADMIN_OUTPUT_PREVIEW_MAX}) AS output,
                        created_at, started_at, finished_at
                 FROM mcp_operations WHERE 1=1"
            );
            let mut args: Vec<rusqlite::types::Value> = Vec::new();
            if !lease_filter.is_empty() {
                args.push(lease_filter.clone().into());
                sql.push_str(&format!(" AND lease_id = ?{}", args.len()));
            }
            if !agent_filter.is_empty() {
                args.push(agent_filter.clone().into());
                sql.push_str(&format!(" AND agent_uuid = ?{}", args.len()));
            }
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(args.iter()), |r| {
                Ok(McpOperation {
                    id: r.get(0)?,
                    lease_id: r.get(1)?,
                    agent_uuid: r.get(2)?,
                    tool_name: r.get(3)?,
                    client_request_id: String::new(),
                    idempotency_key: String::new(),
                    request_digest: String::new(),
                    state: r.get(4)?,
                    exit_code: r.get::<_, Option<i32>>(5)?.unwrap_or(0),
                    truncated: r.get::<_, i64>(6)? != 0,
                    output: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
                    deadline: DateTime::UNIX_EPOCH,
                    created_at: parse_db_time(r.get(8)?),
                    started_at: parse_db_time_opt(r.get(9)?),
                    finished_at: parse_db_time_opt(r.get(10)?),
                })
            })?;
            let mut out = Vec::new();
            for r in rows {
                let op = r?;
                if op.created_at >= cutoff {
                    out.push(op);
                }
            }
            Ok(out)
        })
        .unwrap_or_default();

    let mut ops = ops;
    ops.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    let items: Vec<Value> = ops
        .into_iter()
        .map(|op| {
            json!({
                "id": op.id,
                "lease_id": op.lease_id,
                "agent_uuid": op.agent_uuid,
                "tool_name": op.tool_name,
                "state": op.state,
                "exit_code": op.exit_code,
                "truncated": op.truncated,
                "preview": clip_text(&op.output, ADMIN_OUTPUT_PREVIEW_MAX),
                "created_at": op.created_at,
                "started_at": op.started_at,
                "finished_at": op.finished_at,
            })
        })
        .collect();
    respond_success(json!({ "operations": items }))
}

struct LeaseEditRequest {
    target_uuids: Option<Vec<String>>,
    all_nodes: Option<bool>,
    duration_minutes: Option<Value>,
    long_term: Option<bool>,
    note: Option<String>,
}

impl McpService {
    fn pending_authorization_requests(
        &self,
        now: DateTime<Utc>,
        limit: usize,
    ) -> Result<Vec<McpAuthorizationRequest>, String> {
        let mut rows = self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {AUTH_REQ_COLUMNS} FROM mcp_authorization_requests
                 WHERE status = ?1 ORDER BY created_at DESC LIMIT 100"
            ))?;
            let mapped = stmt.query_map(params![STATUS_PENDING], scan_auth_request)?;
            let mut out = Vec::new();
            for r in mapped {
                out.push(r?);
            }
            Ok(out)
        })?;
        rows.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        let fresh: Vec<McpAuthorizationRequest> =
            rows.into_iter().filter(|r| r.expires_at > now).collect();
        let mut out = unique_pending_authorization_requests(fresh);
        if limit > 0 && out.len() > limit {
            out.truncate(limit);
        }
        Ok(out)
    }

    fn validate_targets(&self, ids: &[String]) -> Result<Vec<String>, String> {
        let ids = compact_strings(ids);
        if ids.is_empty() {
            return Err("select at least one node".to_string());
        }
        let known_list = self.clients.get_client_basic_info_by_uuids(&ids)?;
        let known: HashMap<String, _> = known_list
            .into_iter()
            .map(|c| (c.uuid.clone(), c))
            .collect();
        for id in &ids {
            let Some(node) = known.get(id) else {
                return Err(format!("node not found: {id}"));
            };
            agent_remote_allowed(node).map_err(str::to_string)?;
            if !agent_supports_mcp(node) {
                return Err(ERR_AGENT_UNSUPPORTED.to_string());
            }
        }
        Ok(ids)
    }

    fn validate_target_selection(
        &self,
        all_nodes: bool,
        ids: &[String],
    ) -> Result<Vec<String>, String> {
        if all_nodes {
            return Ok(Vec::new());
        }
        self.validate_targets(ids)
    }

    fn apply_lease_edit(
        &self,
        mut lease: McpLease,
        req: LeaseEditRequest,
        now: DateTime<Utc>,
    ) -> Result<McpLease, String> {
        if req.all_nodes.is_some() || req.target_uuids.is_some() {
            let all_nodes = req.all_nodes.unwrap_or(false);
            if all_nodes {
                lease.target_uuids = encode_target_uuids(&[]);
                lease.all_nodes = true;
            } else if let Some(target_ids) = req.target_uuids {
                let targets = self.validate_target_selection(false, &target_ids)?;
                lease.target_uuids = encode_target_uuids(&targets);
                lease.all_nodes = false;
            } else if lease.all_nodes {
                return Err("select at least one node".to_string());
            } else {
                lease.all_nodes = false;
            }
        }
        if req.duration_minutes.is_some() || req.long_term.is_some() {
            let long_term = req.long_term.unwrap_or(lease.long_term);
            let mut minutes = 0;
            if !long_term {
                let parsed = parse_duration_minutes(req.duration_minutes.as_ref())
                    .map_err(str::to_string)?;
                minutes = validate_lease_duration(parsed, self.site_duration_settings().max_minutes)?;
            }
            let (next_long, expires_at) =
                authorization_policy(Some(long_term), now, minutes).map_err(str::to_string)?;
            lease.long_term = next_long;
            lease.expires_at = expires_at;
        }
        if let Some(note) = req.note {
            let trimmed = note.trim().to_string();
            if trimmed.chars().count() > 200 {
                return Err("note must be at most 200 characters".to_string());
            }
            lease.note = trimmed;
        }
        Ok(lease)
    }
}

fn unique_pending_authorization_requests(
    rows: Vec<McpAuthorizationRequest>,
) -> Vec<McpAuthorizationRequest> {
    let mut seen = HashSet::with_capacity(rows.len());
    let mut out = Vec::with_capacity(rows.len());
    for req in rows {
        let key = format!(
            "{}\x1f{}\x1f{}\x1f{}\x1f{}\x1f{}\x1f{}",
            req.client_id,
            req.redirect_uri,
            req.state,
            req.code_challenge,
            req.code_challenge_method,
            req.resource,
            req.scope
        );
        if seen.insert(key) {
            out.push(req);
        }
    }
    out
}

fn lease_work_must_stop(before: &McpLease, after: &McpLease) -> bool {
    if before.all_nodes != after.all_nodes || before.long_term != after.long_term {
        return true;
    }
    if before.expires_at != after.expires_at {
        return true;
    }
    if before.all_nodes && after.all_nodes {
        return false;
    }
    !same_target_set(&before.target_uuids, &after.target_uuids)
}

fn same_target_set(left: &str, right: &str) -> bool {
    let a = parse_target_uuids(left);
    let b = parse_target_uuids(right);
    if a.len() != b.len() {
        return false;
    }
    let mut counts: HashMap<String, i32> = HashMap::with_capacity(a.len());
    for id in a {
        *counts.entry(id).or_insert(0) += 1;
    }
    for id in b {
        let entry = counts.entry(id).or_insert(0);
        *entry -= 1;
        if *entry < 0 {
            return false;
        }
    }
    true
}

fn ansi_escape_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\x1b(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])").expect("valid ansi regex"))
}

pub fn strip_ansi(value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    ansi_escape_regex()
        .replace_all(value, "")
        .replace('\r', "")
}

pub fn clip_text(value: &str, max: usize) -> String {
    let clean = strip_ansi(value);
    let trimmed = clean.trim();
    if max == 0 || trimmed.chars().count() <= max {
        return trimmed.to_string();
    }
    trimmed.chars().take(max).collect()
}
