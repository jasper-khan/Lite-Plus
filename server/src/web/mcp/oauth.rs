use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rusqlite::{params, OptionalExtension, Transaction};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use tokio::sync::watch;
use url::Url;

use crate::database::dbcore::format_db_time;
use crate::database::models::{McpAuthorizationRequest, McpClient, McpLease, McpToken};
use crate::utils::httpsserver::DirectTlsMarker;
use crate::utils::{requestscheme, version};
use crate::web::remote::remote_management_enabled;
use crate::web::security::is_api_key_valid;
use crate::web::state::AppState;

use super::store::{
    lease_live, scan_auth_request, scan_lease, scan_token, AUTH_REQ_COLUMNS, LEASE_COLUMNS,
    TOKEN_COLUMNS,
};
use super::{
    encode_json_list, exact_redirect_match, hash_token, instance_base, instance_resource,
    new_id, new_opaque_token, parse_redirect_uri, resource_url, same_resource, split_json_list,
    truncate_ttl, verify_pkce, McpService, RefreshWait, TokenPair, ACCESS_TOKEN_TTL_SECS,
    AUTH_CODE_TTL_SECS, ERR_API_KEY_FORBIDDEN, ERR_AUTHORIZATION_DENIED, ERR_CODE_NOT_REDEEMABLE,
    ERR_LEASE_INACTIVE, ERR_REMOTE_DISABLED, ERR_TOKEN_REUSE, KIND_ACCESS, KIND_CODE, KIND_REFRESH,
    PKCE_S256, REASON_REFRESH_REUSE, REASON_REVOKED, SCOPE_AGENT_FULL, STATUS_DENIED,
    STATUS_PENDING, TOKEN_PREFIX_ACCESS, TOKEN_PREFIX_CODE, TOKEN_PREFIX_REFRESH,
};

const MAX_REGISTER_BODY_BYTES: usize = 8 << 10;
const MAX_TOKEN_BODY_BYTES: usize = 64 << 10;
const MAX_MCP_BODY_BYTES: usize = 2 << 20;
const MAX_CLIENT_NAME_RUNES: usize = 120;
const MAX_REDIRECT_URI_COUNT: usize = 8;
const MAX_REDIRECT_URI_LENGTH: usize = 512;
const MAX_REGISTER_PER_IP_MINUTE: usize = 10;
const MAX_UNUSED_MCP_CLIENTS: i64 = 256;
const REFRESH_WAIT_TIMEOUT: Duration = Duration::from_secs(20);

pub async fn reject_public_mcp() -> Response {
    StatusCode::NOT_FOUND.into_response()
}

pub async fn well_known_protected_resource(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
) -> Response {
    if !state.mcp.mcp_enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let direct_tls = req.extensions().get::<DirectTlsMarker>().is_some();
    let headers = req.headers();
    let base = instance_base(headers, req.uri(), peer, direct_tls);
    let mut resp = (
        StatusCode::OK,
        axum::Json(json!({
            "resource": resource_url(&base),
            "authorization_servers": [base],
            "bearer_methods_supported": ["header"],
            "scopes_supported": [SCOPE_AGENT_FULL],
            "resource_name": "Lite MCP",
        })),
    )
        .into_response();
    apply_mcors(headers, resp.headers_mut());
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

pub async fn well_known_authorization_server(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
) -> Response {
    if !state.mcp.mcp_enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let direct_tls = req.extensions().get::<DirectTlsMarker>().is_some();
    let headers = req.headers();
    let base = instance_base(headers, req.uri(), peer, direct_tls);
    let mut resp = (
        StatusCode::OK,
        axum::Json(json!({
            "issuer": base,
            "authorization_endpoint": format!("{base}/oauth/authorize"),
            "token_endpoint": format!("{base}/oauth/token"),
            "registration_endpoint": format!("{base}/oauth/register"),
            "revocation_endpoint": format!("{base}/oauth/revoke"),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": [PKCE_S256],
            "token_endpoint_auth_methods_supported": ["none"],
            "scopes_supported": [SCOPE_AGENT_FULL],
            "resource_indicators_supported": true,
        })),
    )
        .into_response();
    apply_mcors(headers, resp.headers_mut());
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

pub async fn dispatch_oauth(
    State(state): State<Arc<AppState>>,
    Path(path): Path<String>,
    req: Request<Body>,
) -> Response {
    if !state.mcp.mcp_enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let trimmed = path.trim_matches('/');
    let method = req.method().clone();
    match trimmed {
        "register" => match method {
            Method::POST => handle_register(state, req).await,
            Method::OPTIONS => handle_mcors(&state, req.headers()),
            _ => StatusCode::NOT_FOUND.into_response(),
        },
        "authorize" => match method {
            Method::GET => handle_authorize(state, req).await,
            Method::OPTIONS => handle_mcors(&state, req.headers()),
            _ => StatusCode::NOT_FOUND.into_response(),
        },
        "token" => match method {
            Method::POST => handle_token(state, req).await,
            Method::OPTIONS => handle_mcors(&state, req.headers()),
            _ => StatusCode::NOT_FOUND.into_response(),
        },
        "revoke" => match method {
            Method::POST => handle_revoke(state, req).await,
            Method::OPTIONS => handle_mcors(&state, req.headers()),
            _ => StatusCode::NOT_FOUND.into_response(),
        },
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

pub async fn serve_mcp(State(state): State<Arc<AppState>>, req: Request<Body>) -> Response {
    if !state.mcp.mcp_enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    match *req.method() {
        Method::GET | Method::HEAD => handle_mcp_get(&state, req),
        Method::POST => handle_mcp_post(state, req).await,
        Method::OPTIONS => handle_mcors(&state, req.headers()),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

#[derive(Deserialize)]
struct RegisterBody {
    #[serde(default)]
    client_name: String,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    #[allow(dead_code)]
    token_endpoint_auth_method: String,
    #[serde(default)]
    #[allow(dead_code)]
    grant_types: Vec<String>,
    #[serde(default)]
    #[allow(dead_code)]
    response_types: Vec<String>,
}

async fn handle_register(state: Arc<AppState>, req: Request<Body>) -> Response {
    if !state.mcp.mcp_enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let headers = req.headers().clone();
    let client_ip = requestscheme::client_ip(&headers, peer);
    let now = Utc::now();

    if !state.mcp.allow_mcp_register(&client_ip, now) {
        return json_mcors_no_store(
            &headers,
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": "temporarily_unavailable"}),
        );
    }
    let _ = state.mcp.prune_unused_mcp_clients(now);
    if state.mcp.unused_mcp_client_count() >= MAX_UNUSED_MCP_CLIENTS {
        return json_mcors_no_store(
            &headers,
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": "temporarily_unavailable"}),
        );
    }

    let bytes = match to_bytes(req.into_body(), MAX_REGISTER_BODY_BYTES).await {
        Ok(b) => b,
        Err(_) => {
            return json_mcors_no_store(
                &headers,
                StatusCode::BAD_REQUEST,
                json!({"error": "invalid_client_metadata"}),
            );
        }
    };
    let body = match serde_json::from_slice::<RegisterBody>(&bytes) {
        Ok(b) if !b.redirect_uris.is_empty() => b,
        _ => {
            return json_mcors_no_store(
                &headers,
                StatusCode::BAD_REQUEST,
                json!({"error": "invalid_client_metadata"}),
            );
        }
    };
    if body.redirect_uris.len() > MAX_REDIRECT_URI_COUNT {
        return json_mcors_no_store(
            &headers,
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_client_metadata"}),
        );
    }
    let name = body.client_name.trim().to_string();
    if name.chars().count() > MAX_CLIENT_NAME_RUNES {
        return json_mcors_no_store(
            &headers,
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_client_metadata"}),
        );
    }
    let mut allowed = Vec::with_capacity(body.redirect_uris.len());
    for item in body.redirect_uris {
        if item.len() > MAX_REDIRECT_URI_LENGTH || parse_redirect_uri(&item).is_err() {
            return json_mcors_no_store(
                &headers,
                StatusCode::BAD_REQUEST,
                json!({"error": "invalid_redirect_uri"}),
            );
        }
        allowed.push(item);
    }

    let created_at = Utc::now();
    let client = McpClient {
        client_id: new_id("cli_"),
        client_name: name,
        redirect_uris: encode_json_list(&allowed),
        token_endpoint_auth_method: "none".to_string(),
        created_at,
    };
    if state.mcp.save_client(&client).is_err() {
        return json_mcors_no_store(
            &headers,
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": "server_error"}),
        );
    }
    let _ = state
        .mcp
        .queue_registered_client_authorization(&client, &allowed[0], created_at);

    json_mcors_no_store(
        &headers,
        StatusCode::CREATED,
        json!({
            "client_id": client.client_id,
            "client_id_issued_at": client.created_at.timestamp(),
            "client_name": client.client_name,
            "redirect_uris": allowed,
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
        }),
    )
}

async fn handle_authorize(state: Arc<AppState>, req: Request<Body>) -> Response {
    if !state.mcp.mcp_enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let direct_tls = req.extensions().get::<DirectTlsMarker>().is_some();
    let headers = req.headers().clone();
    let uri = req.uri().clone();
    let query = parse_query_map(uri.query().unwrap_or(""));
    let client_id = query.get("client_id").map(|s| s.trim()).unwrap_or("").to_string();
    let redirect_uri = query
        .get("redirect_uri")
        .map(|s| s.trim())
        .unwrap_or("")
        .to_string();
    let state_param = query.get("state").cloned().unwrap_or_default();

    let client = match state.mcp.load_client(&client_id) {
        Ok(Some(c)) => c,
        _ => return plain_no_store(StatusCode::BAD_REQUEST, "unknown client"),
    };
    if !exact_redirect_match(&split_json_list(&client.redirect_uris), &redirect_uri) {
        return plain_no_store(StatusCode::BAD_REQUEST, "invalid redirect_uri");
    }
    if query.get("response_type").map(String::as_str).unwrap_or("") != "code" {
        return oauth_authorize_error(&redirect_uri, &state_param, "unsupported_response_type");
    }
    let challenge = query
        .get("code_challenge")
        .map(|s| s.trim())
        .unwrap_or("")
        .to_string();
    let method = query
        .get("code_challenge_method")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(PKCE_S256);
    if !method.eq_ignore_ascii_case(PKCE_S256) || challenge.is_empty() {
        return oauth_authorize_error(&redirect_uri, &state_param, "invalid_request");
    }
    let inst_resource = instance_resource(&headers, &uri, peer, direct_tls);
    let mut resource = query
        .get("resource")
        .map(|s| s.trim())
        .unwrap_or("")
        .to_string();
    if resource.is_empty() {
        resource = inst_resource.clone();
    }
    if !same_resource(&resource, &inst_resource) {
        return oauth_authorize_error(&redirect_uri, &state_param, "invalid_target");
    }

    let now = Utc::now();
    let ar = McpAuthorizationRequest {
        id: String::new(),
        client_id,
        redirect_uri: redirect_uri.clone(),
        state: state_param.clone(),
        code_challenge: challenge,
        code_challenge_method: PKCE_S256.to_string(),
        resource,
        scope: SCOPE_AGENT_FULL.to_string(),
        owner_user_uuid: String::new(),
        status: STATUS_PENDING.to_string(),
        created_at: now,
        expires_at: now + ChronoDuration::minutes(10),
    };
    let created = match state.mcp.create_authorization_request(ar) {
        Ok(r) => r,
        Err(err) if err == ERR_AUTHORIZATION_DENIED => {
            return oauth_authorize_error(&redirect_uri, &state_param, "access_denied");
        }
        Err(_) => {
            return oauth_authorize_error(&redirect_uri, &state_param, "server_error");
        }
    };
    let encoded_id: String = url::form_urlencoded::byte_serialize(created.id.as_bytes()).collect();
    let location = format!("/admin/remote-management/mcp?authorize={encoded_id}");
    Response::builder()
        .status(StatusCode::FOUND)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::LOCATION, location)
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::FOUND.into_response())
}

async fn handle_token(state: Arc<AppState>, req: Request<Body>) -> Response {
    if !state.mcp.mcp_enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let headers = req.headers().clone();
    let values = token_form(req).await;
    match values.get("grant_type").map(String::as_str).unwrap_or("") {
        "authorization_code" => handle_authorization_code(&state, &headers, &values),
        "refresh_token" => handle_refresh_token(&state, &headers, &values).await,
        _ => json_mcors_no_store(
            &headers,
            StatusCode::BAD_REQUEST,
            json!({"error": "unsupported_grant_type"}),
        ),
    }
}

async fn token_form(req: Request<Body>) -> HashMap<String, String> {
    let ct = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let Ok(bytes) = to_bytes(req.into_body(), MAX_TOKEN_BODY_BYTES).await else {
        return HashMap::new();
    };
    if ct.contains("application/x-www-form-urlencoded") || (!ct.contains("json") && bytes.contains(&b'=')) {
        let mut map = HashMap::new();
        for (k, v) in url::form_urlencoded::parse(&bytes) {
            map.entry(k.into_owned()).or_insert_with(|| v.into_owned());
        }
        if !map.is_empty() {
            return map;
        }
    }
    if let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(&bytes) {
        let mut map = HashMap::new();
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                map.insert(k, s.to_string());
            }
        }
        return map;
    }
    HashMap::new()
}

fn handle_authorization_code(
    state: &AppState,
    headers: &HeaderMap,
    values: &HashMap<String, String>,
) -> Response {
    let code = values.get("code").map(|s| s.trim()).unwrap_or("");
    let verifier = values.get("code_verifier").map(|s| s.trim()).unwrap_or("");
    let client_id = values.get("client_id").map(|s| s.trim()).unwrap_or("");
    let redirect_uri = values.get("redirect_uri").map(|s| s.trim()).unwrap_or("");
    let resource = values.get("resource").map(|s| s.trim()).unwrap_or("");
    let now = Utc::now();

    let token = match state.mcp.load_token_by_hash_and_kind(&hash_token(code), KIND_CODE) {
        Ok(Some(t)) => t,
        Ok(None) => return write_authorization_code_error(headers, ERR_CODE_NOT_REDEEMABLE),
        Err(e) => return write_authorization_code_error(headers, &e),
    };
    if token.used
        || token.expires_at <= now
        || token.client_id != client_id
        || token.redirect_uri != redirect_uri
    {
        return json_mcors_no_store(headers, StatusCode::BAD_REQUEST, json!({"error": "invalid_grant"}));
    }
    if verify_pkce(&token.code_challenge_method, &token.code_challenge, verifier).is_err() {
        return json_mcors_no_store(headers, StatusCode::BAD_REQUEST, json!({"error": "invalid_grant"}));
    }
    if !resource.is_empty() && !same_resource(resource, &token.resource) {
        return json_mcors_no_store(
            headers,
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_target"}),
        );
    }
    let lease = match state.mcp.load_live_lease(&token.lease_id, now) {
        Ok(l) => l,
        Err(e) => return write_authorization_code_error(headers, &e),
    };
    match state.mcp.redeem_authorization_code(
        &lease,
        &token.hash,
        &token.client_id,
        &token.redirect_uri,
        &token.resource,
    ) {
        Ok(pair) => write_token_response(headers, &pair),
        Err(e) => write_authorization_code_error(headers, &e),
    }
}

fn write_authorization_code_error(headers: &HeaderMap, err: &str) -> Response {
    let (status, code) = if err == ERR_CODE_NOT_REDEEMABLE || err == ERR_LEASE_INACTIVE {
        (StatusCode::BAD_REQUEST, "invalid_grant")
    } else {
        (StatusCode::INTERNAL_SERVER_ERROR, "server_error")
    };
    json_mcors_no_store(headers, status, json!({"error": code}))
}

async fn handle_refresh_token(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    values: &HashMap<String, String>,
) -> Response {
    let refresh = values
        .get("refresh_token")
        .map(|s| s.trim())
        .unwrap_or("")
        .to_string();
    let client_id = values.get("client_id").map(|s| s.trim()).unwrap_or("");
    let now = Utc::now();

    let token = match state
        .mcp
        .load_token_by_hash_and_kind(&hash_token(&refresh), KIND_REFRESH)
    {
        Ok(Some(t)) => t,
        _ => {
            return json_mcors_no_store(
                headers,
                StatusCode::BAD_REQUEST,
                json!({"error": "invalid_grant"}),
            );
        }
    };
    if client_id != token.client_id {
        return json_mcors_no_store(
            headers,
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_client"}),
        );
    }
    let lease = match state.mcp.load_live_lease(&token.lease_id, now) {
        Ok(l) => l,
        Err(_) => {
            return json_mcors_no_store(
                headers,
                StatusCode::BAD_REQUEST,
                json!({"error": "invalid_grant"}),
            );
        }
    };

    let existing_wait: Option<Arc<RefreshWait>> = {
        let mut map = state.mcp.refresh_in.lock().unwrap();
        if let Some(w) = map.get(&refresh) {
            Some(Arc::clone(w))
        } else {
            let (done_tx, _) = watch::channel(false);
            let wait = Arc::new(RefreshWait {
                done_tx,
                pair: Mutex::new(None),
            });
            map.insert(refresh.clone(), Arc::clone(&wait));
            None
        }
    };

    if let Some(pending) = existing_wait {
        let mut rx = pending.done_tx.subscribe();
        if !*rx.borrow() {
            if tokio::time::timeout(REFRESH_WAIT_TIMEOUT, rx.changed())
                .await
                .is_err()
            {
                return json_mcors_no_store(
                    headers,
                    StatusCode::GATEWAY_TIMEOUT,
                    json!({"error": "temporarily_unavailable"}),
                );
            }
        }
        let pair_opt = pending.pair.lock().unwrap().clone();
        let Some(pair) = pair_opt else {
            return json_mcors_no_store(
                headers,
                StatusCode::BAD_REQUEST,
                json!({"error": "invalid_grant"}),
            );
        };
        if pair.err.is_some() {
            return json_mcors_no_store(
                headers,
                StatusCode::BAD_REQUEST,
                json!({"error": "invalid_grant"}),
            );
        }
        if state.mcp.load_live_lease(&token.lease_id, Utc::now()).is_err() {
            return json_mcors_no_store(
                headers,
                StatusCode::BAD_REQUEST,
                json!({"error": "invalid_grant"}),
            );
        }
        return write_token_response(headers, &pair);
    }

    // We are the singleflight leader for this refresh token.
    let wait = {
        let map = state.mcp.refresh_in.lock().unwrap();
        Arc::clone(map.get(&refresh).expect("refresh wait entry"))
    };

    let finish_err = |msg: &str| {
        *wait.pair.lock().unwrap() = Some(TokenPair {
            access: String::new(),
            refresh: String::new(),
            expires_in: 0,
            scope: String::new(),
            token_type: String::new(),
            resource: String::new(),
            lease_id: String::new(),
            err: Some(msg.to_string()),
        });
        let _ = wait.done_tx.send(true);
        state.mcp.refresh_in.lock().unwrap().remove(&refresh);
    };

    if token.used {
        let _ = state.mcp.revoke_family(&token.family_id, REASON_REFRESH_REUSE);
        finish_err(ERR_TOKEN_REUSE);
        return json_mcors_no_store(headers, StatusCode::BAD_REQUEST, json!({"error": "invalid_grant"}));
    }
    if token.expires_at <= now {
        finish_err(ERR_LEASE_INACTIVE);
        return json_mcors_no_store(headers, StatusCode::BAD_REQUEST, json!({"error": "invalid_grant"}));
    }

    let rotate_res = state.mcp.rotate_refresh_token(&lease, &token, now);
    match rotate_res {
        Ok(pair) => {
            *wait.pair.lock().unwrap() = Some(pair.clone());
            let _ = wait.done_tx.send(true);
            // Briefly tolerate a lost HTTP response for 30s; later reuse still revokes.
            let mcp_arc = Arc::clone(&state.mcp);
            let refresh_key = refresh.clone();
            let wait_ptr = Arc::clone(&wait);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(30)).await;
                let mut map = mcp_arc.refresh_in.lock().unwrap();
                if map.get(&refresh_key).map(|w| Arc::ptr_eq(w, &wait_ptr)).unwrap_or(false) {
                    map.remove(&refresh_key);
                }
            });
            write_token_response(headers, &pair)
        }
        Err(err) => {
            finish_err(&err);
            if err == ERR_TOKEN_REUSE {
                let _ = state.mcp.revoke_family(&token.family_id, REASON_REFRESH_REUSE);
                return json_mcors_no_store(
                    headers,
                    StatusCode::BAD_REQUEST,
                    json!({"error": "invalid_grant"}),
                );
            }
            if err == ERR_LEASE_INACTIVE {
                return json_mcors_no_store(
                    headers,
                    StatusCode::BAD_REQUEST,
                    json!({"error": "invalid_grant"}),
                );
            }
            json_mcors_no_store(
                headers,
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": "server_error"}),
            )
        }
    }
}

async fn handle_revoke(state: Arc<AppState>, req: Request<Body>) -> Response {
    if !state.mcp.mcp_enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let headers = req.headers().clone();
    let values = token_form(req).await;
    let token = values.get("token").map(|s| s.trim()).unwrap_or("");
    if !token.is_empty() {
        if let Ok(Some(stored)) = state.mcp.load_token_by_hash(&hash_token(token)) {
            let _ = state.mcp.revoke_family(&stored.family_id, REASON_REVOKED);
        }
    }
    let mut resp = StatusCode::OK.into_response();
    apply_mcors(&headers, resp.headers_mut());
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn handle_mcp_get(state: &AppState, req: Request<Body>) -> Response {
    if !state.mcp.mcp_enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let direct_tls = req.extensions().get::<DirectTlsMarker>().is_some();
    let headers = req.headers();
    let uri = req.uri();

    let plain = bearer_token(headers);
    if plain.is_empty() {
        return mcp_challenge(
            headers,
            uri,
            peer,
            direct_tls,
            "invalid_token",
            "MCP access token is required",
        );
    }
    if is_site_api_key(state, headers) {
        return mcp_challenge(
            headers,
            uri,
            peer,
            direct_tls,
            "invalid_token",
            ERR_API_KEY_FORBIDDEN,
        );
    }
    if state.mcp.lookup_access(&plain, Utc::now()).is_err() {
        return mcp_challenge(
            headers,
            uri,
            peer,
            direct_tls,
            "invalid_token",
            "MCP access token is invalid or expired",
        );
    }
    if !remote_management_enabled(&state.config) {
        return mcp_challenge(
            headers,
            uri,
            peer,
            direct_tls,
            "invalid_token",
            ERR_REMOTE_DISABLED,
        );
    }
    let mut resp = StatusCode::METHOD_NOT_ALLOWED.into_response();
    apply_mcors(headers, resp.headers_mut());
    resp.headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static("POST, OPTIONS"));
    resp
}

async fn handle_mcp_post(state: Arc<AppState>, req: Request<Body>) -> Response {
    if !state.mcp.mcp_enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let direct_tls = req.extensions().get::<DirectTlsMarker>().is_some();
    let headers = req.headers().clone();
    let uri = req.uri().clone();

    if is_site_api_key(&state, &headers) {
        return mcp_challenge(
            &headers,
            &uri,
            peer,
            direct_tls,
            "invalid_token",
            ERR_API_KEY_FORBIDDEN,
        );
    }
    let plain = bearer_token(&headers);
    if plain.is_empty() {
        return mcp_challenge(
            &headers,
            &uri,
            peer,
            direct_tls,
            "invalid_token",
            "MCP access token is required",
        );
    }
    let (_, lease) = match state.mcp.lookup_access(&plain, Utc::now()) {
        Ok(pair) => pair,
        Err(_) => {
            return mcp_challenge(
                &headers,
                &uri,
                peer,
                direct_tls,
                "invalid_token",
                "MCP access token is invalid or expired",
            );
        }
    };
    if !state.mcp.mcp_enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    if !remote_management_enabled(&state.config) {
        return mcp_challenge(
            &headers,
            &uri,
            peer,
            direct_tls,
            "invalid_token",
            ERR_REMOTE_DISABLED,
        );
    }

    let body = match to_bytes(req.into_body(), MAX_MCP_BODY_BYTES).await {
        Ok(b) => b,
        Err(_) => {
            return json_mcors_no_store(
                &headers,
                StatusCode::BAD_REQUEST,
                json_rpc_error(Value::Null, -32700, "failed to read request"),
            );
        }
    };
    let (messages, batch) = match parse_json_rpc(&body) {
        Ok(parsed) => parsed,
        Err(_) => {
            return json_mcors_no_store(
                &headers,
                StatusCode::BAD_REQUEST,
                json_rpc_error(Value::Null, -32700, "parse error"),
            );
        }
    };

    let client_ip = peer.map(|p| p.ip().to_string()).unwrap_or_default();
    let mut results = Vec::with_capacity(messages.len());
    for msg in messages {
        if !msg.contains_key("id") {
            continue;
        }
        results.push(dispatch_rpc(&state, &lease, msg, &client_ip).await);
    }
    if batch {
        return json_mcors_no_store(&headers, StatusCode::OK, Value::Array(results));
    }
    if results.is_empty() {
        let mut resp = StatusCode::ACCEPTED.into_response();
        apply_mcors(&headers, resp.headers_mut());
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return resp;
    }
    json_mcors_no_store(&headers, StatusCode::OK, results.into_iter().next().unwrap())
}

async fn dispatch_rpc(
    state: &AppState,
    lease: &McpLease,
    message: Map<String, Value>,
    client_ip: &str,
) -> Value {
    let id = message.get("id").cloned().unwrap_or(Value::Null);
    let method = message
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("");
    let params = message
        .get("params")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    match method {
        "initialize" => json_rpc_result(
            id,
            json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {
                    "tools": { "listChanged": false },
                },
                "serverInfo": {
                    "name": "Lite",
                    "version": version::CURRENT_VERSION,
                },
                "instructions": "This MCP authorization grants terminal, exec, file management, and nodemgt (inbounds, outbounds, routes, forwarding chains, sync, and connectivity tests) on the selected Lite nodes until it expires or is revoked. It is not an administrator account.",
            }),
        ),
        "ping" => json_rpc_result(id, json!({})),
        "tools/list" => json_rpc_result(id, json!({ "tools": super::tools::tool_descriptors() })),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params
                .get("arguments")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            match state.mcp.call_tool_with_ip(lease, name, args, client_ip).await {
                Ok(result) => {
                    let encoded = serde_json::to_string(&result).unwrap_or_default();
                    json_rpc_result(
                        id,
                        json!({
                            "content": [{"type": "text", "text": encoded}],
                            "structuredContent": result,
                            "isError": false,
                        }),
                    )
                }
                Err(err) => json_rpc_result(
                    id,
                    json!({
                        "content": [{"type": "text", "text": err}],
                        "isError": true,
                    }),
                ),
            }
        }
        _ => json_rpc_error(id, -32601, "method not found"),
    }
}

fn handle_mcors(state: &AppState, headers: &HeaderMap) -> Response {
    if !state.mcp.mcp_enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut resp = StatusCode::NO_CONTENT.into_response();
    apply_mcors(headers, resp.headers_mut());
    resp
}

pub(crate) fn apply_mcors(req_headers: &HeaderMap, resp_headers: &mut HeaderMap) {
    let origin = req_headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if origin.is_empty() {
        return;
    }
    if let Ok(val) = HeaderValue::from_str(origin) {
        resp_headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, val);
    }
    resp_headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    resp_headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    resp_headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(
            "Authorization, Content-Type, MCP-Protocol-Version, Mcp-Session-Id, Last-Event-ID, Accept",
        ),
    );
    resp_headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("Mcp-Session-Id, WWW-Authenticate"),
    );
    resp_headers.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from_static("600"),
    );
}

fn mcp_challenge(
    headers: &HeaderMap,
    uri: &Uri,
    peer: Option<SocketAddr>,
    direct_tls: bool,
    err_code: &str,
    message: &str,
) -> Response {
    let status = if err_code == "insufficient_scope" {
        StatusCode::FORBIDDEN
    } else {
        StatusCode::UNAUTHORIZED
    };
    let base = instance_base(headers, uri, peer, direct_tls);
    let mut resp = json_mcors_no_store(
        headers,
        status,
        json!({
            "error": err_code,
            "error_description": message,
        }),
    );
    let www = format!(
        "Bearer realm=\"Lite MCP\", resource_metadata=\"{base}/.well-known/oauth-protected-resource/mcp\""
    );
    if let Ok(val) = HeaderValue::from_str(&www) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, val);
    }
    resp
}

fn json_mcors_no_store(headers: &HeaderMap, status: StatusCode, body: Value) -> Response {
    let mut resp = (status, axum::Json(body)).into_response();
    apply_mcors(headers, resp.headers_mut());
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn plain_no_store(status: StatusCode, msg: &str) -> Response {
    Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from(msg.to_string()))
        .unwrap_or_else(|_| status.into_response())
}

fn write_token_response(headers: &HeaderMap, pair: &TokenPair) -> Response {
    json_mcors_no_store(
        headers,
        StatusCode::OK,
        json!({
            "access_token": pair.access,
            "refresh_token": pair.refresh,
            "token_type": pair.token_type,
            "expires_in": pair.expires_in,
            "scope": pair.scope,
            "resource": pair.resource,
        }),
    )
}

fn oauth_authorize_error(redirect_uri: &str, state: &str, code: &str) -> Response {
    let Ok(mut target) = parse_redirect_uri(redirect_uri) else {
        return plain_no_store(StatusCode::BAD_REQUEST, code);
    };
    let mut pairs: Vec<(String, String)> = target
        .query_pairs()
        .filter(|(k, _)| k != "error" && (state.is_empty() || k != "state"))
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    pairs.push(("error".to_string(), code.to_string()));
    if !state.is_empty() {
        pairs.push(("state".to_string(), state.to_string()));
    }
    target.query_pairs_mut().clear().extend_pairs(pairs);
    Response::builder()
        .status(StatusCode::FOUND)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::LOCATION, target.as_str())
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::FOUND.into_response())
}

fn parse_query_map(raw: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(raw.as_bytes()) {
        out.entry(k.into_owned()).or_insert_with(|| v.into_owned());
    }
    out
}

fn bearer_token(headers: &HeaderMap) -> String {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim();
    if let Some(head) = raw.get(..7) {
        if head.eq_ignore_ascii_case("bearer ") {
            return raw.get(7..).unwrap_or("").trim().to_string();
        }
    }
    String::new()
}

fn is_site_api_key(state: &AppState, headers: &HeaderMap) -> bool {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim();
    is_api_key_valid(raw, &state.config)
}

fn json_rpc_error(id: Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
    })
}

fn json_rpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn parse_json_rpc(body: &[u8]) -> Result<(Vec<Map<String, Value>>, bool), &'static str> {
    let trimmed = std::str::from_utf8(body).map_err(|_| "invalid utf-8")?.trim();
    if trimmed.is_empty() {
        return Err("empty body");
    }
    if trimmed.starts_with('[') {
        let batch: Vec<Map<String, Value>> = serde_json::from_str(trimmed).map_err(|_| "parse")?;
        return Ok((batch, true));
    }
    let single: Map<String, Value> = serde_json::from_str(trimmed).map_err(|_| "parse")?;
    Ok((vec![single], false))
}

pub(crate) fn authorization_request_ready(req: &McpAuthorizationRequest) -> bool {
    !req.code_challenge.trim().is_empty()
}

fn same_authorization_identity(a: &McpAuthorizationRequest, b: &McpAuthorizationRequest) -> bool {
    a.redirect_uri == b.redirect_uri
        && a.state == b.state
        && a.code_challenge == b.code_challenge
        && a.code_challenge_method == b.code_challenge_method
        && a.resource == b.resource
        && a.scope == b.scope
}

impl McpService {
    pub(crate) fn allow_mcp_register(&self, ip: &str, now: DateTime<Utc>) -> bool {
        let key = if ip.trim().is_empty() {
            "unknown".to_string()
        } else {
            ip.trim().to_string()
        };
        let window = now - ChronoDuration::minutes(1);
        let mut hits = self.register_hits.lock().unwrap();
        let entry = hits.entry(key).or_default();
        entry.retain(|t| *t > window);
        if entry.len() >= MAX_REGISTER_PER_IP_MINUTE {
            return false;
        }
        entry.push(now);
        true
    }

    pub(crate) fn queue_registered_client_authorization(
        &self,
        client: &McpClient,
        redirect_uri: &str,
        now: DateTime<Utc>,
    ) -> Result<(), String> {
        let _ = self.create_authorization_request(McpAuthorizationRequest {
            id: String::new(),
            client_id: client.client_id.clone(),
            redirect_uri: redirect_uri.to_string(),
            state: String::new(),
            code_challenge: String::new(),
            code_challenge_method: PKCE_S256.to_string(),
            resource: String::new(),
            scope: SCOPE_AGENT_FULL.to_string(),
            owner_user_uuid: String::new(),
            status: STATUS_PENDING.to_string(),
            created_at: now,
            expires_at: now + ChronoDuration::minutes(10),
        })?;
        Ok(())
    }

    pub(crate) fn create_authorization_request(
        &self,
        mut req: McpAuthorizationRequest,
    ) -> Result<McpAuthorizationRequest, String> {
        let _guard = self.authorize_mu.lock().unwrap();
        if self.client_has_denied_authorization(&req.client_id)? {
            return Err(ERR_AUTHORIZATION_DENIED.to_string());
        }
        let now = if req.created_at == DateTime::UNIX_EPOCH {
            let t = Utc::now();
            req.created_at = t;
            t
        } else {
            req.created_at
        };
        if req.expires_at == DateTime::UNIX_EPOCH {
            req.expires_at = now + ChronoDuration::minutes(10);
        }

        let pending: Vec<McpAuthorizationRequest> = self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {AUTH_REQ_COLUMNS} FROM mcp_authorization_requests
                 WHERE status = ?1 AND client_id = ?2 ORDER BY created_at ASC"
            ))?;
            let rows = stmt.query_map(params![STATUS_PENDING, req.client_id], scan_auth_request)?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })?;

        for existing in &pending {
            if existing.expires_at <= now {
                continue;
            }
            if same_authorization_identity(existing, &req) {
                return Ok(existing.clone());
            }
        }
        if !req.code_challenge.trim().is_empty() {
            for existing in pending {
                if existing.expires_at <= now || !existing.code_challenge.trim().is_empty() {
                    continue;
                }
                self.db.with_conn(|conn| {
                    conn.execute(
                        "UPDATE mcp_authorization_requests
                         SET redirect_uri = ?1, state = ?2, code_challenge = ?3,
                             code_challenge_method = ?4, resource = ?5, scope = ?6, expires_at = ?7
                         WHERE id = ?8",
                        params![
                            req.redirect_uri,
                            req.state,
                            req.code_challenge,
                            req.code_challenge_method,
                            req.resource,
                            req.scope,
                            format_db_time(req.expires_at),
                            existing.id,
                        ],
                    )?;
                    Ok(())
                })?;
                let mut upgraded = existing;
                upgraded.redirect_uri = req.redirect_uri;
                upgraded.state = req.state;
                upgraded.code_challenge = req.code_challenge;
                upgraded.code_challenge_method = req.code_challenge_method;
                upgraded.resource = req.resource;
                upgraded.scope = req.scope;
                upgraded.expires_at = req.expires_at;
                return Ok(upgraded);
            }
        }
        if req.id.is_empty() {
            req.id = new_id("ar_");
        }
        if req.status.is_empty() {
            req.status = STATUS_PENDING.to_string();
        }
        self.db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO mcp_authorization_requests (
                    id, client_id, redirect_uri, state, code_challenge,
                    code_challenge_method, resource, scope, owner_user_uuid,
                    status, created_at, expires_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    req.id,
                    req.client_id,
                    req.redirect_uri,
                    req.state,
                    req.code_challenge,
                    req.code_challenge_method,
                    req.resource,
                    req.scope,
                    req.owner_user_uuid,
                    req.status,
                    format_db_time(req.created_at),
                    format_db_time(req.expires_at),
                ],
            )?;
            Ok(())
        })?;
        Ok(req)
    }

    fn client_has_denied_authorization(&self, client_id: &str) -> Result<bool, String> {
        let client_id = client_id.trim();
        if client_id.is_empty() {
            return Ok(false);
        }
        let count: i64 = self.db.with_conn(|conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM mcp_authorization_requests WHERE client_id = ?1 AND status = ?2",
                params![client_id, STATUS_DENIED],
                |r| r.get(0),
            )
        })?;
        Ok(count > 0)
    }

    pub(crate) fn load_token_by_hash_and_kind(
        &self,
        hash: &str,
        kind: &str,
    ) -> Result<Option<McpToken>, String> {
        self.db.with_conn(|conn| {
            conn.query_row(
                &format!("SELECT {TOKEN_COLUMNS} FROM mcp_tokens WHERE hash = ?1 AND kind = ?2 LIMIT 1"),
                params![hash, kind],
                scan_token,
            )
            .optional()
        })
    }

    pub(crate) fn load_token_by_hash(&self, hash: &str) -> Result<Option<McpToken>, String> {
        self.db.with_conn(|conn| {
            conn.query_row(
                &format!("SELECT {TOKEN_COLUMNS} FROM mcp_tokens WHERE hash = ?1 LIMIT 1"),
                params![hash],
                scan_token,
            )
            .optional()
        })
    }

    pub(crate) fn lookup_access(
        &self,
        plain: &str,
        now: DateTime<Utc>,
    ) -> Result<(McpToken, McpLease), String> {
        let token = self
            .load_token_by_hash_and_kind(&hash_token(plain), KIND_ACCESS)?
            .ok_or_else(|| ERR_LEASE_INACTIVE.to_string())?;
        if token.used || token.expires_at <= now {
            return Err(ERR_LEASE_INACTIVE.to_string());
        }
        let lease = self.load_live_lease(&token.lease_id, now)?;
        Ok((token, lease))
    }

    pub(crate) fn issue_authorization_code(
        &self,
        lease: &McpLease,
        req: &McpAuthorizationRequest,
        now: DateTime<Utc>,
    ) -> Result<String, String> {
        let (plain, hash) = new_opaque_token(TOKEN_PREFIX_CODE);
        let exp = now + ChronoDuration::seconds(AUTH_CODE_TTL_SECS);
        self.db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO mcp_tokens (
                    hash, kind, family_id, lease_id, client_id, redirect_uri,
                    code_challenge, code_challenge_method, resource, used, expires_at, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, ?10, ?11)",
                params![
                    hash,
                    KIND_CODE,
                    lease.token_family_id,
                    lease.id,
                    req.client_id,
                    req.redirect_uri,
                    req.code_challenge,
                    req.code_challenge_method,
                    req.resource,
                    format_db_time(exp),
                    format_db_time(now),
                ],
            )?;
            Ok(())
        })?;
        Ok(plain)
    }

    pub(crate) fn redeem_authorization_code(
        &self,
        lease: &McpLease,
        code_hash: &str,
        client_id: &str,
        redirect_uri: &str,
        resource: &str,
    ) -> Result<TokenPair, String> {
        let mut logic_err: Option<String> = None;
        let mut out_pair: Option<TokenPair> = None;
        self.db.with_conn_mut(|conn| {
            let tx = conn.transaction()?;
            let now = Utc::now();
            let code_row: Option<McpToken> = tx
                .query_row(
                    &format!("SELECT {TOKEN_COLUMNS} FROM mcp_tokens WHERE hash = ?1 AND kind = ?2 LIMIT 1"),
                    params![code_hash, KIND_CODE],
                    scan_token,
                )
                .optional()?;
            let Some(tok) = code_row else {
                logic_err = Some(ERR_CODE_NOT_REDEEMABLE.to_string());
                return Ok(());
            };
            if tok.used
                || tok.expires_at <= now
                || tok.lease_id != lease.id
                || tok.family_id != lease.token_family_id
                || tok.client_id != client_id
            {
                logic_err = Some(ERR_CODE_NOT_REDEEMABLE.to_string());
                return Ok(());
            }
            let consumed = tx.execute(
                "UPDATE mcp_tokens SET used = 1
                 WHERE hash = ?1 AND kind = ?2 AND COALESCE(used, 0) = 0
                   AND lease_id = ?3 AND family_id = ?4 AND client_id = ?5",
                params![code_hash, KIND_CODE, lease.id, lease.token_family_id, client_id],
            )?;
            if consumed != 1 {
                logic_err = Some(ERR_CODE_NOT_REDEEMABLE.to_string());
                return Ok(());
            }
            let live: Option<McpLease> = tx
                .query_row(
                    &format!("SELECT {LEASE_COLUMNS} FROM mcp_leases WHERE id = ?1 LIMIT 1"),
                    params![lease.id],
                    scan_lease,
                )
                .optional()?;
            let Some(live) = live else {
                logic_err = Some(ERR_LEASE_INACTIVE.to_string());
                return Ok(());
            };
            if !lease_live(&live, now) {
                logic_err = Some(ERR_LEASE_INACTIVE.to_string());
                return Ok(());
            }
            if live.oauth_client_id != client_id || live.token_family_id != lease.token_family_id {
                logic_err = Some(ERR_CODE_NOT_REDEEMABLE.to_string());
                return Ok(());
            }
            match issue_token_pair_in_tx(&tx, &live, client_id, redirect_uri, resource, now) {
                Ok(pair) => {
                    tx.commit()?;
                    out_pair = Some(pair);
                }
                Err(e) => {
                    logic_err = Some(e);
                }
            }
            Ok(())
        })?;
        if let Some(err) = logic_err {
            return Err(err);
        }
        out_pair.ok_or_else(|| "server_error".to_string())
    }

    fn rotate_refresh_token(
        &self,
        lease: &McpLease,
        token: &McpToken,
        now: DateTime<Utc>,
    ) -> Result<TokenPair, String> {
        let mut logic_err: Option<String> = None;
        let mut out_pair: Option<TokenPair> = None;
        self.db.with_conn_mut(|conn| {
            let tx = conn.transaction()?;
            let live: Option<McpLease> = tx
                .query_row(
                    &format!("SELECT {LEASE_COLUMNS} FROM mcp_leases WHERE id = ?1 LIMIT 1"),
                    params![lease.id],
                    scan_lease,
                )
                .optional()?;
            let Some(live) = live else {
                logic_err = Some(ERR_LEASE_INACTIVE.to_string());
                return Ok(());
            };
            if !lease_live(&live, now) {
                logic_err = Some(ERR_LEASE_INACTIVE.to_string());
                return Ok(());
            }
            let cur_tok: Option<McpToken> = tx
                .query_row(
                    &format!("SELECT {TOKEN_COLUMNS} FROM mcp_tokens WHERE hash = ?1 LIMIT 1"),
                    params![token.hash],
                    scan_token,
                )
                .optional()?;
            let Some(cur_tok) = cur_tok else {
                logic_err = Some(ERR_TOKEN_REUSE.to_string());
                return Ok(());
            };
            if cur_tok.used || cur_tok.expires_at <= now {
                logic_err = Some(ERR_TOKEN_REUSE.to_string());
                return Ok(());
            }
            let updated = tx.execute(
                "UPDATE mcp_tokens SET used = 1 WHERE hash = ?1 AND COALESCE(used, 0) = 0",
                params![token.hash],
            )?;
            if updated != 1 {
                logic_err = Some(ERR_TOKEN_REUSE.to_string());
                return Ok(());
            }
            match issue_token_pair_in_tx(
                &tx,
                &live,
                &token.client_id,
                &token.redirect_uri,
                &token.resource,
                now,
            ) {
                Ok(pair) => {
                    tx.commit()?;
                    out_pair = Some(pair);
                }
                Err(e) => {
                    logic_err = Some(e);
                }
            }
            Ok(())
        })?;
        if let Some(err) = logic_err {
            return Err(err);
        }
        out_pair.ok_or_else(|| "server_error".to_string())
    }
}

fn issue_token_pair_in_tx(
    tx: &Transaction<'_>,
    lease: &McpLease,
    client_id: &str,
    redirect_uri: &str,
    resource: &str,
    now: DateTime<Utc>,
) -> Result<TokenPair, String> {
    let access_ttl = truncate_ttl(
        now,
        lease.expires_at,
        ChronoDuration::seconds(ACCESS_TOKEN_TTL_SECS),
    );
    let refresh_ttl = truncate_ttl(now, lease.expires_at, lease.expires_at - now);
    if access_ttl <= ChronoDuration::zero() || refresh_ttl <= ChronoDuration::zero() {
        return Err(ERR_LEASE_INACTIVE.to_string());
    }
    let (access_plain, access_hash) = new_opaque_token(TOKEN_PREFIX_ACCESS);
    let (refresh_plain, refresh_hash) = new_opaque_token(TOKEN_PREFIX_REFRESH);

    let now_str = format_db_time(now);
    tx.execute(
        "INSERT INTO mcp_tokens (
            hash, kind, family_id, lease_id, client_id, redirect_uri,
            code_challenge, code_challenge_method, resource, used, expires_at, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, '', '', ?7, 0, ?8, ?9)",
        params![
            access_hash,
            KIND_ACCESS,
            lease.token_family_id,
            lease.id,
            client_id,
            redirect_uri,
            resource,
            format_db_time(now + access_ttl),
            now_str,
        ],
    )
    .map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT INTO mcp_tokens (
            hash, kind, family_id, lease_id, client_id, redirect_uri,
            code_challenge, code_challenge_method, resource, used, expires_at, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, '', '', ?7, 0, ?8, ?9)",
        params![
            refresh_hash,
            KIND_REFRESH,
            lease.token_family_id,
            lease.id,
            client_id,
            redirect_uri,
            resource,
            format_db_time(now + refresh_ttl),
            now_str,
        ],
    )
    .map_err(|e| e.to_string())?;

    Ok(TokenPair {
        access: access_plain,
        refresh: refresh_plain,
        expires_in: access_ttl.num_seconds(),
        scope: SCOPE_AGENT_FULL.to_string(),
        token_type: "Bearer".to_string(),
        resource: resource.to_string(),
        lease_id: lease.id.clone(),
        err: None,
    })
}

pub(crate) fn url_with_code(redirect_uri: &str, code: &str, state: &str) -> Result<String, &'static str> {
    let mut parsed: Url = parse_redirect_uri(redirect_uri)?;
    let mut pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(k, _)| k != "code" && (state.is_empty() || k != "state"))
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    pairs.push(("code".to_string(), code.to_string()));
    if !state.is_empty() {
        pairs.push(("state".to_string(), state.to_string()));
    }
    parsed.query_pairs_mut().clear().extend_pairs(pairs);
    Ok(parsed.to_string())
}

pub(crate) fn url_with_error(redirect_uri: &str, code: &str, state: &str) -> Result<String, &'static str> {
    let mut parsed: Url = parse_redirect_uri(redirect_uri)?;
    let mut pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(k, _)| k != "error" && (state.is_empty() || k != "state"))
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    pairs.push(("error".to_string(), code.to_string()));
    if !state.is_empty() {
        pairs.push(("state".to_string(), state.to_string()));
    }
    parsed.query_pairs_mut().clear().extend_pairs(pairs);
    Ok(parsed.to_string())
}
