use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::{to_bytes, Body};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Extension, Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::database::accounts::{
    session_for_display, session_lookup_key, MAX_SESSION_TTL_SECONDS, MIN_SESSION_TTL_SECONDS,
};
use crate::database::auditlog::{self, AdminLogQuery};
use crate::database::models::OidcProvider;
use crate::database::{config, public_info};
use crate::rpc::{
    ContextMeta, JsonRpcError, JsonRpcRequest, JsonRpcResponse, MethodMeta, ParamMeta,
    ParsedRequests, PrincipalType, DEFAULT_NAMESPACE, INTERNAL_ERROR, INVALID_PARAMS,
    INVALID_REQUEST, METHOD_NOT_FOUND, NOT_FOUND, PARSE_ERROR, PERMISSION_DENIED, ROLE_ADMIN,
    RPC_VERSION, UNAUTHENTICATED,
};
use crate::utils::{themehttp, timeutil, version};
use crate::web::api_admin::avatar_url;
use crate::web::auth::{verify_sensitive_2fa_core, AuthContext};
use crate::database::metricstore::infer_driver_from_dsn;
use crate::web::oauth;
use crate::web::passkey;
use crate::web::security::ws_origin_allowed;
use crate::web::state::AppState;

// --- Visitor Audit Rate Limiter ---

const VISITOR_MAX_EVENT_LEN: usize = 64;
const VISITOR_MAX_PATH_LEN: usize = 512;
const VISITOR_MAX_ROUTE_LEN: usize = 128;
const VISITOR_MAX_TARGET_LEN: usize = 128;
const VISITOR_MAX_UA_LEN: usize = 512;
const VISITOR_MAX_DETAIL_LEN: usize = 2048;
const VISITOR_MAX_MSG_LEN: usize = 4096;
const VISITOR_RATE_PER_MINUTE: f64 = 30.0;
const VISITOR_RATE_BURST: f64 = 10.0;
const VISITOR_MAX_ENTRIES: usize = 10_000;
const VISITOR_ENTRY_TTL: Duration = Duration::from_secs(600);
const VISITOR_CLEANUP_INTERVAL: Duration = Duration::from_secs(60);

struct VisitorRateState {
    tokens: f64,
    last_refill: Instant,
    last_seen: Instant,
}

pub struct VisitorAuditRateLimiter {
    entries: HashMap<String, VisitorRateState>,
    last_cleanup: Option<Instant>,
}

impl VisitorAuditRateLimiter {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            last_cleanup: None,
        }
    }

    pub fn allow(&mut self, ip: &str, now: Instant) -> bool {
        let key = {
            let t = ip.trim();
            if t.is_empty() {
                "<unknown>".to_string()
            } else {
                t.to_string()
            }
        };
        if self
            .last_cleanup
            .map(|t| now.duration_since(t) >= VISITOR_CLEANUP_INTERVAL)
            .unwrap_or(true)
        {
            self.entries
                .retain(|_, s| now.duration_since(s.last_seen) < VISITOR_ENTRY_TTL);
            self.last_cleanup = Some(now);
        }
        match self.entries.get_mut(&key) {
            None => {
                if self.entries.len() >= VISITOR_MAX_ENTRIES {
                    return false;
                }
                self.entries.insert(
                    key,
                    VisitorRateState {
                        tokens: VISITOR_RATE_BURST - 1.0,
                        last_refill: now,
                        last_seen: now,
                    },
                );
                true
            }
            Some(st) => {
                if now > st.last_refill {
                    let mins = now.duration_since(st.last_refill).as_secs_f64() / 60.0;
                    st.tokens = (st.tokens + mins * VISITOR_RATE_PER_MINUTE).min(VISITOR_RATE_BURST);
                    st.last_refill = now;
                }
                st.last_seen = now;
                if st.tokens < 1.0 {
                    false
                } else {
                    st.tokens -= 1.0;
                    true
                }
            }
        }
    }
}

// --- Dispatch & Transport ---

const PRIVATE_SITE_WHITELIST: &[&str] = &[
    "public:getMe",
    "public:getPublicSettings",
    "public:getVersion",
    "public:recordVisitorEvent",
];

fn context_meta_from_auth(auth: &AuthContext) -> ContextMeta {
    ContextMeta {
        principal: auth.principal.clone(),
        permission: auth.principal.primary_role().to_string(),
        user_uuid: auth.principal.user_uuid.clone(),
        user: auth.user.clone(),
        session_token: auth.session_token.clone(),
        client_uuid: auth.principal.client_uuid.clone(),
        client_token: auth.client_token.clone(),
        remote_ip: auth.remote_ip.clone(),
        user_agent: auth.user_agent.clone(),
        temp_share_valid: auth.temp_share_valid,
        sensitive_2fa_verified: auth.sensitive_2fa_verified,
    }
}

pub async fn dispatch(
    state: &Arc<AppState>,
    meta: &ContextMeta,
    headers: Option<&HeaderMap>,
    req: JsonRpcRequest,
) -> JsonRpcResponse {
    // 1. Sensitive 2FA check if applicable
    if !meta.sensitive_2fa_verified
        && state.rpc.is_sensitive(&req.method)
        && state.rpc.check_principal(&meta.principal, &req.method)
    {
        let mut code = extract_request_2fa_code(&req);
        if code.is_empty() {
            if let Some(hdrs) = headers {
                code = header_2fa_code(hdrs);
            }
        }
        if let Err(err) =
            verify_sensitive_2fa_core(state, &meta.principal.user_uuid, &code, meta.principal.is_api_key)
        {
            return JsonRpcResponse::error(req.id, PERMISSION_DENIED, err, None);
        }
    }

    // 2. Private site check
    if meta.principal.kind == PrincipalType::Anonymous
        && !PRIVATE_SITE_WHITELIST.contains(&req.method.as_str())
        && !meta.temp_share_valid
        && state.config.get_bool_no_write(config::PRIVATE_SITE_KEY, false)
    {
        return JsonRpcResponse::error(
            req.id,
            PERMISSION_DENIED,
            "Private site enabled, please login first",
            None,
        );
    }

    // 3. ACL check
    if !state.rpc.check_principal(&meta.principal, &req.method) {
        return JsonRpcResponse::error(req.id, PERMISSION_DENIED, "Permission denied", None);
    }

    // 4. Admin session liveness check
    if admin_session_rejected(state, meta, &req.method) {
        return JsonRpcResponse::error(req.id, PERMISSION_DENIED, "session expired", None);
    }

    // 5. Lookup handler (supports default "common:" namespace fallback)
    let handler = state.rpc.get_handler(&req.method).or_else(|| {
        if !req.method.contains(':') && !req.method.starts_with("rpc.") {
            state
                .rpc
                .get_handler(&format!("{DEFAULT_NAMESPACE}:{}", req.method))
        } else {
            None
        }
    });
    let Some(h) = handler else {
        return JsonRpcResponse::error(
            req.id,
            METHOD_NOT_FOUND,
            "method not found",
            Some(json!(req.method)),
        );
    };

    let req_id = req.id.clone();
    match h(meta.clone(), req).await {
        Ok(Value::Null) => JsonRpcResponse::success_null(req_id),
        Ok(val) => JsonRpcResponse::success(req_id, val),
        Err(err) => err.into_response(req_id),
    }
}

fn admin_session_rejected(state: &AppState, meta: &ContextMeta, method: &str) -> bool {
    if !method.starts_with("admin:") {
        return false;
    }
    if meta.principal.is_api_key || meta.principal.kind == PrincipalType::ApiKey {
        return false;
    }
    if meta.session_token.is_empty() {
        return false;
    }
    !state
        .accounts
        .session_still_valid(&meta.principal.user_uuid, &meta.session_token)
}

fn extract_request_2fa_code(req: &JsonRpcRequest) -> String {
    for key in ["2fa_code", "two_factor_code", "otp"] {
        if let Some(v) = req.get_param_str(key) {
            if !v.is_empty() {
                return v;
            }
        }
    }
    String::new()
}

fn header_2fa_code(headers: &HeaderMap) -> String {
    for h in ["x-2fa-code", "x-two-factor-code"] {
        if let Some(v) = headers.get(h).and_then(|val| val.to_str().ok()) {
            if !v.is_empty() {
                return v.to_string();
            }
        }
    }
    String::new()
}

pub async fn on_rpc_post(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    let headers = req.headers().clone();
    let body = match to_bytes(req.into_body(), 4 << 20).await {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(JsonRpcResponse::error(
                    None,
                    PARSE_ERROR,
                    "read body error",
                    Some(json!(e.to_string())),
                )),
            )
                .into_response();
        }
    };
    let parsed = match crate::rpc::parse_requests(&body) {
        Ok(p) => p,
        Err(err) => {
            return (StatusCode::BAD_REQUEST, axum::Json(err.into_response(None))).into_response();
        }
    };
    let meta = context_meta_from_auth(&auth);

    match parsed {
        ParsedRequests::Single(rreq) => {
            let resp = dispatch(&state, &meta, Some(&headers), rreq).await;
            (StatusCode::OK, axum::Json(resp)).into_response()
        }
        ParsedRequests::Batch(reqs) => {
            let mut responses = Vec::with_capacity(reqs.len());
            for rreq in reqs {
                responses.push(dispatch(&state, &meta, Some(&headers), rreq).await);
            }
            (StatusCode::OK, axum::Json(responses)).into_response()
        }
    }
}

pub async fn on_rpc_ws(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    req_headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let peer_addr = peer.map(|Extension(c)| c.0);
    if !ws_origin_allowed(&req_headers, peer_addr, &state.config) {
        return (
            StatusCode::FORBIDDEN,
            axum::Json(json!({"status": "error", "error": "WebSocket origin not allowed"})),
        )
            .into_response();
    }
    let meta = context_meta_from_auth(&auth);
    ws.on_upgrade(move |socket| handle_rpc_ws(socket, state, meta, req_headers))
}

async fn handle_rpc_ws(
    mut socket: WebSocket,
    state: Arc<AppState>,
    meta: ContextMeta,
    headers: HeaderMap,
) {
    while let Some(Ok(msg)) = socket.recv().await {
        let payload = match msg {
            Message::Text(t) => t.as_bytes().to_vec(),
            Message::Binary(b) => b.to_vec(),
            Message::Close(_) => break,
            Message::Ping(_) | Message::Pong(_) => continue,
        };
        let req: JsonRpcRequest = match serde_json::from_slice(&payload) {
            Ok(r) => r,
            Err(e) => {
                let err_resp = JsonRpcResponse::error(
                    None,
                    INVALID_REQUEST,
                    format!("bad request: {e}"),
                    None,
                );
                if let Ok(text) = serde_json::to_string(&err_resp) {
                    if socket.send(Message::Text(text.into())).await.is_err() {
                        break;
                    }
                }
                continue;
            }
        };
        if let Err(jerr) = req.validate() {
            let err_resp = jerr.into_response(req.id);
            if let Ok(text) = serde_json::to_string(&err_resp) {
                if socket.send(Message::Text(text.into())).await.is_err() {
                    break;
                }
            }
            continue;
        }
        let resp = dispatch(&state, &meta, Some(&headers), req).await;
        if let Ok(text) = serde_json::to_string(&resp) {
            if socket.send(Message::Text(text.into())).await.is_err() {
                break;
            }
        }
    }
}

// --- Declarative REST -> RPC Bridge ---

#[derive(Clone, Copy)]
pub enum BridgeRender {
    Standard,
    Flat,
    Raw,
}

pub async fn bridge_call(
    state: Arc<AppState>,
    auth: AuthContext,
    method: &str,
    render: BridgeRender,
    success_msg: &str,
    path_params: Vec<(&str, String)>,
    query_params: &[&str],
    req: Request<Body>,
) -> Response {
    let headers = req.headers().clone();
    let raw_query = req.uri().query().unwrap_or("").to_string();
    let body_bytes = match to_bytes(req.into_body(), 4 << 20).await {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(json!({"status": "error", "message": "Invalid or missing request body"})),
            )
                .into_response();
        }
    };

    let body_val: Option<Value> = if body_bytes.is_empty() {
        None
    } else {
        match serde_json::from_slice(&body_bytes) {
            Ok(v) => Some(v),
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    axum::Json(
                        json!({"status": "error", "message": "Invalid or missing request body"}),
                    ),
                )
                    .into_response();
            }
        }
    };

    let params_val = if let Some(Value::Array(arr)) = body_val {
        if path_params.is_empty() && query_params.is_empty() {
            Value::Array(arr)
        } else {
            Value::Object(Map::new())
        }
    } else {
        let mut obj = match body_val {
            Some(Value::Object(m)) => m,
            _ => Map::new(),
        };
        for (k, v) in path_params {
            if !v.is_empty() {
                obj.insert(k.to_string(), Value::String(v));
            }
        }
        if !query_params.is_empty() && !raw_query.is_empty() {
            for (k, v) in url::form_urlencoded::parse(raw_query.as_bytes()) {
                if query_params.contains(&k.as_ref()) && !v.is_empty() {
                    obj.insert(k.into_owned(), Value::String(v.into_owned()));
                }
            }
        }
        Value::Object(obj)
    };

    let meta = context_meta_from_auth(&auth);
    let rpc_req = JsonRpcRequest {
        jsonrpc: RPC_VERSION.to_string(),
        method: method.to_string(),
        params: Some(params_val),
        id: None,
    };
    let resp = dispatch(&state, &meta, Some(&headers), rpc_req).await;
    render_bridge_response(render, success_msg, resp)
}

fn rpc_error_http_status(code: i32) -> StatusCode {
    match code {
        INVALID_PARAMS | INVALID_REQUEST | PARSE_ERROR => StatusCode::BAD_REQUEST,
        PERMISSION_DENIED | UNAUTHENTICATED => StatusCode::UNAUTHORIZED,
        NOT_FOUND => StatusCode::NOT_FOUND,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn render_bridge_response(
    render: BridgeRender,
    success_msg: &str,
    resp: JsonRpcResponse,
) -> Response {
    if let Some(err) = resp.error {
        return (
            rpc_error_http_status(err.code),
            axum::Json(json!({"status": "error", "message": err.message})),
        )
            .into_response();
    }
    match render {
        BridgeRender::Raw => (
            StatusCode::OK,
            axum::Json(resp.result.unwrap_or(Value::Null)),
        )
            .into_response(),
        BridgeRender::Flat => {
            let mut out = Map::new();
            out.insert("status".into(), json!("success"));
            if let Some(Value::Object(m)) = resp.result {
                for (k, v) in m {
                    out.insert(k, v);
                }
            }
            (StatusCode::OK, axum::Json(Value::Object(out))).into_response()
        }
        BridgeRender::Standard => {
            let mut out = Map::new();
            out.insert("status".into(), json!("success"));
            out.insert("message".into(), json!(success_msg));
            if let Some(data) = resp.result {
                if !data.is_null() {
                    out.insert("data".into(), data);
                }
            }
            (StatusCode::OK, axum::Json(Value::Object(out))).into_response()
        }
    }
}

// --- Helper functions for RPC handlers ---

pub fn deny_api_key(meta: &ContextMeta) -> Result<(), JsonRpcError> {
    if meta.principal.is_api_key || meta.principal.kind == PrincipalType::ApiKey {
        return Err(JsonRpcError::new(
            PERMISSION_DENIED,
            "API keys cannot perform this action",
            None,
        ));
    }
    if meta.principal.kind != PrincipalType::User || meta.session_token.is_empty() {
        return Err(JsonRpcError::new(
            PERMISSION_DENIED,
            "This action requires an administrator session",
            None,
        ));
    }
    Ok(())
}

// --- Register ALL S1 RPC Methods ---

pub fn register_s1_methods(state: &Arc<AppState>) {
    let rpc = &state.rpc;

    // 1. public:getMe
    let _ = rpc.register_group(
        "public",
        "getMe",
        Arc::new(|meta, _req| {
            Box::pin(async move {
                let Some(ref u) = meta.user else {
                    return Ok(json!({"username": "Guest", "logged_in": false}));
                };
                Ok(json!({
                    "username": u.username,
                    "logged_in": true,
                    "uuid": u.uuid,
                    "sso_type": u.sso_type,
                    "sso_id": u.sso_id,
                    "2fa_enabled": !u.two_factor.is_empty(),
                    "has_password": !u.passwd.is_empty(),
                    "language": u.language,
                    "color": u.color,
                    "avatar_url": avatar_url(&u.avatar_version),
                }))
            })
        }),
        "Get current user info (guest-aware)",
    );

    // 2. public:getPublicSettings
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            "public",
            "getPublicSettings",
            Arc::new(move |meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let retention = st
                        .metrics
                        .get_retention_summary()
                        .await
                        .ok()
                        .map(|s| (s.all_positive, s.max_days as i64));
                    let mut info =
                        public_info::get_public_info_with_retention(&st.db, &st.config, retention)
                            .map_err(|e| JsonRpcError::new(INTERNAL_ERROR, e, None))?;
                    if meta.temp_share_valid {
                        info.insert("private_site".into(), json!(false));
                    }
                    Ok(Value::Object(info))
                })
            }),
            "Get public site settings",
        );
    }

    // 3. public:getVersion
    let _ = rpc.register_group(
        "public",
        "getVersion",
        Arc::new(|_meta, _req| {
            Box::pin(async move {
                Ok(json!({
                    "version": version::CURRENT_VERSION,
                    "hash": version::VERSION_HASH,
                    "deployment": version::deployment_type(),
                }))
            })
        }),
        "Get server version",
    );

    // 4. public:recordVisitorEvent
    {
        let st = Arc::clone(state);
        let _ = rpc.register(
            "public:recordVisitorEvent",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_record_visitor_event(&st, &meta, &req) })
            }),
            MethodMeta {
                name: "public:recordVisitorEvent".into(),
                summary: "Record a frontend visitor audit event".into(),
                description: String::new(),
                params: vec![
                    ParamMeta {
                        name: "event".into(),
                        r#type: "string".into(),
                        required: true,
                        description: "Short event name, such as page_view or node_open".into(),
                    },
                    ParamMeta {
                        name: "action".into(),
                        r#type: "string".into(),
                        required: false,
                        description: "Alias of event".into(),
                    },
                    ParamMeta {
                        name: "operation".into(),
                        r#type: "string".into(),
                        required: false,
                        description: "Alias of event".into(),
                    },
                    ParamMeta {
                        name: "path".into(),
                        r#type: "string".into(),
                        required: false,
                        description: "Frontend path or URL path, without secrets".into(),
                    },
                    ParamMeta {
                        name: "route".into(),
                        r#type: "string".into(),
                        required: false,
                        description: "Frontend route name".into(),
                    },
                    ParamMeta {
                        name: "target".into(),
                        r#type: "string".into(),
                        required: false,
                        description: "Optional target identifier".into(),
                    },
                    ParamMeta {
                        name: "detail".into(),
                        r#type: "object".into(),
                        required: false,
                        description: "Optional bounded metadata supplied by the frontend".into(),
                    },
                ],
                returns: "{ status: string }".into(),
            },
        );
    }

    // 5. common:getMe
    let _ = rpc.register_group(
        "common",
        "getMe",
        Arc::new(|meta, _req| {
            Box::pin(async move {
                match meta.principal.kind {
                    PrincipalType::User | PrincipalType::ApiKey => {
                        let Some(ref u) = meta.user else {
                            return Ok(json!({
                                "2fa_enabled": false,
                                "has_password": false,
                                "logged_in": true,
                                "sso_id": "",
                                "sso_type": "",
                                "username": "api_key",
                                "uuid": "",
                                "language": "",
                                "color": "",
                            }));
                        };
                        let mut obj = json!({
                            "2fa_enabled": !u.two_factor.is_empty(),
                            "has_password": !u.passwd.is_empty(),
                            "logged_in": true,
                            "sso_id": u.sso_id,
                            "sso_type": u.sso_type,
                            "username": u.username,
                            "uuid": u.uuid,
                            "language": u.language,
                            "color": u.color,
                        });
                        let av = avatar_url(&u.avatar_version);
                        if !av.is_empty() {
                            obj.as_object_mut()
                                .unwrap()
                                .insert("avatar_url".into(), json!(av));
                        }
                        Ok(obj)
                    }
                    PrincipalType::Agent => Ok(json!({
                        "2fa_enabled": false,
                        "has_password": false,
                        "logged_in": true,
                        "sso_id": "client",
                        "sso_type": "client",
                        "username": "client",
                        "uuid": meta.client_uuid,
                        "language": "",
                        "color": "",
                    })),
                    _ => Ok(json!({
                        "2fa_enabled": false,
                        "has_password": false,
                        "logged_in": false,
                        "sso_id": "",
                        "sso_type": "",
                        "username": "",
                        "uuid": "",
                        "language": "",
                        "color": "",
                    })),
                }
            })
        }),
        "Get current principal identity",
    );

    // 6. common:getPublicInfo
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            "common",
            "getPublicInfo",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let retention = st
                        .metrics
                        .get_retention_summary()
                        .await
                        .ok()
                        .map(|s| (s.all_positive, s.max_days as i64));
                    let info =
                        public_info::get_public_info_with_retention(&st.db, &st.config, retention)
                            .map_err(|e| {
                                JsonRpcError::new(
                                    INTERNAL_ERROR,
                                    "Failed to get public info",
                                    Some(json!(e)),
                                )
                            })?;
                    Ok(Value::Object(info))
                })
            }),
            "Get public info",
        );
    }

    // 7. common:getVersion
    let _ = rpc.register_group(
        "common",
        "getVersion",
        Arc::new(|_meta, _req| {
            Box::pin(async move {
                Ok(json!({
                    "version": version::CURRENT_VERSION,
                    "hash": version::VERSION_HASH,
                    "deployment": version::deployment_type(),
                }))
            })
        }),
        "Get server version",
    );

    // 8. admin:getSettings
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getSettings",
            Arc::new(move |meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    st.message_sender.ensure_routes().map_err(|e| {
                        JsonRpcError::new(
                            INTERNAL_ERROR,
                            format!("Failed to prepare notification routes: {e}"),
                            None,
                        )
                    })?;
                    let mut all = st.config.get_all().map_err(|e| {
                        JsonRpcError::new(
                            INTERNAL_ERROR,
                            format!("Failed to get settings: {e}"),
                            None,
                        )
                    })?;
                    strip_retired_admin_settings(&mut all);
                    if meta.principal.is_api_key || meta.principal.kind == PrincipalType::ApiKey {
                        all.insert(config::API_KEY_KEY.into(), json!(""));
                    }
                    Ok(Value::Object(all))
                })
            }),
            "Get all settings",
        );
    }

    // 9. admin:editSettings
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "editSettings",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_edit_settings(&st, &meta, &req).await })
            }),
            "Update settings (partial)",
        );
    }

    // 10. admin:getLogs
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getLogs",
            Arc::new(move |_meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_get_logs(&st, &req) })
            }),
            "Get audit logs (paged, optionally filtered by message type)",
        );
    }

    // 11. admin:getDatabaseSize
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getDatabaseSize",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_get_database_size(&st).await })
            }),
            "Get main and monitoring database storage usage",
        );
    }

    // 12. admin:vacuumDatabase
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "vacuumDatabase",
            Arc::new(move |meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_vacuum_database(&st, &meta).await })
            }),
            "Reclaim space in the main and monitoring databases",
        );
    }

    // 13. admin:getSessions
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getSessions",
            Arc::new(move |meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let sessions = st.accounts.get_all_sessions().map_err(|e| {
                        JsonRpcError::new(
                            INTERNAL_ERROR,
                            format!("Failed to retrieve sessions: {e}"),
                            None,
                        )
                    })?;
                    let now = Utc::now();
                    let ttl = st.accounts.session_ttl();
                    let display: Vec<_> = sessions
                        .into_iter()
                        .map(|s| session_for_display(s, now, ttl))
                        .collect();
                    let current = if meta.session_token.is_empty() {
                        String::new()
                    } else {
                        session_lookup_key(&meta.session_token)
                    };
                    Ok(json!({
                        "current": current,
                        "data": display,
                        "server_time": now,
                    }))
                })
            }),
            "List all login sessions",
        );
    }

    // 14. admin:deleteSession
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "deleteSession",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    deny_api_key(&meta)?;
                    let session = req.get_param_str("session").unwrap_or_default();
                    if session.is_empty() {
                        return Err(JsonRpcError::new(
                            INVALID_PARAMS,
                            "session is required",
                            None,
                        ));
                    }
                    st.accounts.delete_session(&session).map_err(|e| {
                        JsonRpcError::new(
                            INTERNAL_ERROR,
                            format!("Failed to delete session: {e}"),
                            None,
                        )
                    })?;
                    st.remotectl.revoke_login(&session);
                    auditlog::event(
                        &st.db,
                        &meta.remote_ip,
                        &meta.user_uuid,
                        "info",
                        "audit.session_delete",
                        None,
                    );
                    Ok(Value::Null)
                })
            }),
            "Delete a session by token",
        );
    }

    // 15. admin:deleteAllSessions
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "deleteAllSessions",
            Arc::new(move |meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    deny_api_key(&meta)?;
                    st.accounts.delete_all_sessions().map_err(|e| {
                        JsonRpcError::new(
                            INTERNAL_ERROR,
                            format!("Failed to delete all sessions: {e}"),
                            None,
                        )
                    })?;
                    st.remotectl.revoke_all();
                    auditlog::event(
                        &st.db,
                        &meta.remote_ip,
                        &meta.user_uuid,
                        "warn",
                        "audit.session_delete_all",
                        None,
                    );
                    Ok(Value::Null)
                })
            }),
            "Delete all sessions",
        );
    }

    // 16. admin:getXtermjsSettings & admin:setXtermjsSettings
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getXtermjsSettings",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_get_xtermjs(&st) })
            }),
            "Get xterm.js terminal settings",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "setXtermjsSettings",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_set_xtermjs(&st, &meta, &req) })
            }),
            "Set xterm.js terminal settings",
        );
    }

    // 17. admin:getDashboardSettings & admin:setDashboardSettings
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getDashboardSettings",
            Arc::new(move |_meta, _req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    let ds = load_dashboard_settings(&st);
                    Ok(serde_json::to_value(ds).unwrap_or(Value::Null))
                })
            }),
            "Get dashboard layout settings",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "setDashboardSettings",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move { handle_set_dashboard_settings(&st, &meta, &req) })
            }),
            "Set dashboard layout settings",
        );
    }

    // 18. admin:getOidcProvider & admin:setOidcProvider
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "getOidcProvider",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    deny_api_key(&meta)?;
                    let provider = req.get_param_str("provider").unwrap_or_default();
                    if !provider.is_empty() {
                        match oauth::get_oidc_config_by_name(&st.db, &provider) {
                            Ok(Some(cfg)) => Ok(serde_json::to_value(cfg).unwrap_or(Value::Null)),
                            Ok(None) => Err(JsonRpcError::new(
                                NOT_FOUND,
                                format!("Provider not found: {provider}"),
                                None,
                            )),
                            Err(e) => Err(JsonRpcError::new(
                                NOT_FOUND,
                                format!("Provider not found: {e}"),
                                None,
                            )),
                        }
                    } else {
                        Ok(serde_json::to_value(oauth::provider_config_templates())
                            .unwrap_or(Value::Null))
                    }
                })
            }),
            "Get OIDC provider config or templates",
        );
    }
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "setOidcProvider",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    deny_api_key(&meta)?;
                    let oidc_cfg: OidcProvider =
                        serde_json::from_value(req.params.clone().unwrap_or(json!({})))
                            .map_err(|e| {
                                JsonRpcError::new(
                                    INVALID_PARAMS,
                                    format!("Invalid configuration: {e}"),
                                    None,
                                )
                            })?;
                    if oidc_cfg.name.is_empty() {
                        return Err(JsonRpcError::new(
                            INVALID_PARAMS,
                            "Provider name is required",
                            None,
                        ));
                    }
                    if !oauth::provider_exists(&oidc_cfg.name) {
                        return Err(JsonRpcError::new(
                            NOT_FOUND,
                            format!("Provider not found: {}", oidc_cfg.name),
                            None,
                        ));
                    }
                    oauth::save_oidc_config(&st.db, &oidc_cfg).map_err(|e| {
                        JsonRpcError::new(
                            INTERNAL_ERROR,
                            format!("Failed to save OIDC provider configuration: {e}"),
                            None,
                        )
                    })?;
                    let active = st.config.get_string(config::OAUTH_PROVIDER_KEY, "github");
                    if active == oidc_cfg.name {
                        st.oauth
                            .load_provider(&oidc_cfg.name, &oidc_cfg.addition)
                            .map_err(|e| {
                                JsonRpcError::new(
                                    INTERNAL_ERROR,
                                    format!("Failed to load OIDC provider: {e}"),
                                    None,
                                )
                            })?;
                    }
                    Ok(json!({"message": "OIDC provider set successfully"}))
                })
            }),
            "Set OIDC provider config",
        );
    }

    // 19. admin:updateAccountPreferences
    {
        let st = Arc::clone(state);
        let _ = rpc.register_group(
            ROLE_ADMIN,
            "updateAccountPreferences",
            Arc::new(move |meta, req| {
                let st = Arc::clone(&st);
                Box::pin(async move {
                    #[derive(Deserialize)]
                    struct PrefReq {
                        language: Option<String>,
                        color: Option<String>,
                    }
                    let parsed: PrefReq =
                        serde_json::from_value(req.params.clone().unwrap_or(json!({})))
                            .map_err(|_| {
                                JsonRpcError::new(
                                    INVALID_PARAMS,
                                    "Invalid preference request",
                                    None,
                                )
                            })?;
                    let Some(ref user) = meta.user else {
                        return Err(JsonRpcError::new(
                            PERMISSION_DENIED,
                            "An administrator account session is required",
                            None,
                        ));
                    };
                    if user.uuid.is_empty() {
                        return Err(JsonRpcError::new(
                            PERMISSION_DENIED,
                            "An administrator account session is required",
                            None,
                        ));
                    }
                    st.accounts
                        .update_user_preferences(
                            &user.uuid,
                            parsed.language.as_deref(),
                            parsed.color.as_deref(),
                        )
                        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e.to_string(), None))?;
                    Ok(Value::Null)
                })
            }),
            "Update the current administrator's language and color preferences",
        );
    }
}

// --- Detailed Method Implementations ---

fn handle_record_visitor_event(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let allowed = state
        .visitor_limiter
        .lock()
        .unwrap()
        .allow(&meta.remote_ip, Instant::now());
    if !allowed {
        return Ok(json!({"status": "rate_limited"}));
    }
    let enabled = state
        .config
        .get_bool(config::VISITOR_AUDIT_ENABLED_KEY, false);
    if !enabled {
        return Ok(json!({"status": "disabled"}));
    }
    #[derive(Deserialize)]
    struct VisitorParams {
        #[serde(default)]
        event: String,
        #[serde(default)]
        action: String,
        #[serde(default)]
        operation: String,
        #[serde(default)]
        path: String,
        #[serde(default)]
        route: String,
        #[serde(default)]
        target: String,
        #[serde(default)]
        detail: Option<Map<String, Value>>,
    }
    let parsed: VisitorParams = serde_json::from_value(req.params.clone().unwrap_or(json!({})))
        .map_err(|e| JsonRpcError::new(INVALID_PARAMS, format!("Invalid params: {e}"), None))?;

    let raw_event = [&parsed.event, &parsed.action, &parsed.operation]
        .into_iter()
        .find(|s| !s.trim().is_empty())
        .map(String::as_str)
        .unwrap_or("");
    let event = normalize_visitor_event(raw_event);
    if event.is_empty() {
        return Err(JsonRpcError::new(INVALID_PARAMS, "event is required", None));
    }

    let detail_json = build_visitor_message(
        event,
        parsed.path.trim().to_string(),
        parsed.route.trim().to_string(),
        parsed.target.trim().to_string(),
        meta.user_agent.trim().to_string(),
        parsed.detail,
    )
    .map_err(|_| JsonRpcError::new(INVALID_PARAMS, "Invalid detail", None))?;

    auditlog::event_pairs(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "visitor",
        "audit.visitor",
        &[("detail", &detail_json)],
    );
    Ok(json!({"status": "success"}))
}

fn normalize_visitor_event(raw: &str) -> String {
    let lower = raw.trim().to_lowercase();
    let mut out = String::new();
    let mut count = 0usize;
    for ch in lower.chars() {
        let mapped = if ch == '_' || ch == '-' || ch == ':' || ch == '.' || ch.is_alphanumeric() {
            Some(ch)
        } else if ch.is_whitespace() {
            Some('_')
        } else {
            None
        };
        if let Some(c) = mapped {
            if count >= VISITOR_MAX_EVENT_LEN {
                break;
            }
            out.push(c);
            count += 1;
        }
    }
    out
}

fn truncate_chars(s: &str, limit: usize) -> String {
    if limit == 0 {
        return String::new();
    }
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= limit {
        return s.to_string();
    }
    if limit <= 3 {
        return chars[..limit].iter().collect();
    }
    let prefix: String = chars[..limit - 3].iter().collect();
    format!("{prefix}...")
}

fn build_visitor_message(
    event: String,
    path: String,
    route: String,
    target: String,
    user_agent: String,
    detail: Option<Map<String, Value>>,
) -> Result<String, ()> {
    #[derive(Serialize)]
    struct Msg {
        event: String,
        #[serde(skip_serializing_if = "String::is_empty")]
        path: String,
        #[serde(skip_serializing_if = "String::is_empty")]
        route: String,
        #[serde(skip_serializing_if = "String::is_empty")]
        target: String,
        #[serde(skip_serializing_if = "String::is_empty")]
        user_agent: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        detail: Option<Map<String, Value>>,
    }
    let bounded_detail = detail.and_then(|d| {
        if d.is_empty() {
            return None;
        }
        let encoded = serde_json::to_vec(&d).ok()?;
        if encoded.len() <= VISITOR_MAX_DETAIL_LEN {
            Some(d)
        } else {
            let mut m = Map::new();
            m.insert("truncated".into(), json!(true));
            m.insert("size".into(), json!(encoded.len()));
            Some(m)
        }
    });
    let mut msg = Msg {
        event: truncate_chars(&event, VISITOR_MAX_EVENT_LEN),
        path: truncate_chars(&path, VISITOR_MAX_PATH_LEN),
        route: truncate_chars(&route, VISITOR_MAX_ROUTE_LEN),
        target: truncate_chars(&target, VISITOR_MAX_TARGET_LEN),
        user_agent: truncate_chars(&user_agent, VISITOR_MAX_UA_LEN),
        detail: bounded_detail,
    };
    let mut reduced = false;
    loop {
        let encoded = serde_json::to_string(&msg).map_err(|_| ())?;
        if encoded.len() <= VISITOR_MAX_MSG_LEN {
            return Ok(encoded);
        }
        if msg.detail.is_some() && !reduced {
            let mut m = Map::new();
            m.insert("truncated".into(), json!(true));
            msg.detail = Some(m);
            reduced = true;
            continue;
        }
        let fields = [
            msg.path.chars().count(),
            msg.user_agent.chars().count(),
            msg.route.chars().count(),
            msg.target.chars().count(),
        ];
        let (idx, max_len) = fields
            .iter()
            .enumerate()
            .max_by_key(|(_, &l)| l)
            .map(|(i, &l)| (i, l))
            .unwrap_or((0, 0));
        if max_len == 0 {
            return Err(());
        }
        match idx {
            0 => msg.path = truncate_chars(&msg.path, max_len / 2),
            1 => msg.user_agent = truncate_chars(&msg.user_agent, max_len / 2),
            2 => msg.route = truncate_chars(&msg.route, max_len / 2),
            _ => msg.target = truncate_chars(&msg.target, max_len / 2),
        }
    }
}

fn strip_retired_admin_settings(cst: &mut Map<String, Value>) {
    cst.remove(config::CLOUDFLARE_TUNNEL_TOKEN_KEY);
    cst.remove(config::LOW_RESOURCE_MODE_KEY);
    cst.remove(config::SITE_FACTORY_DEFAULTS_KEY);
    cst.remove(config::METRIC_DOWNSAMPLING_ENABLED_KEY);
    cst.remove(config::AUTO_DISCOVERY_KEY_KEY);
}

const HUMAN_SESSION_SETTING_KEYS: &[&str] = &[
    config::CUSTOM_HEAD_KEY,
    config::CUSTOM_BODY_KEY,
    config::THEME_KEY,
    config::DISABLE_PASSWORD_LOGIN_KEY,
    config::OAUTH_ENABLED_KEY,
    config::OAUTH_PROVIDER_KEY,
    config::API_KEY_KEY,
    config::CORS_ORIGIN_CHECK_ENABLED_KEY,
    config::CORS_ALLOWED_ORIGINS_KEY,
    config::WS_ORIGIN_CHECK_ENABLED_KEY,
    config::WS_ALLOWED_ORIGINS_KEY,
    config::ALLOW_REMOTE_MANAGEMENT_KEY,
    config::ALLOW_MCP_KEY,
    "metric_db_type",
    config::METRIC_DB_DRIVER_KEY,
    config::METRIC_DB_DSN_KEY,
];

const METRIC_STORE_CONFIG_KEYS: &[&str] = &[
    "metric_db_type",
    config::METRIC_DB_DRIVER_KEY,
    config::METRIC_DB_DSN_KEY,
    config::METRIC_TABLE_PREFIX_KEY,
    config::METRIC_MAX_OPEN_CONNS_KEY,
    config::METRIC_MAX_IDLE_CONNS_KEY,
];

fn merged_metric_config(
    state: &AppState,
    cfg: &Map<String, Value>,
) -> crate::database::metricstore::MetricStoreConfig {
    let mut merged = state.metrics.load_config();
    if let Some(s) = cfg.get("metric_db_type").and_then(Value::as_str) {
        if !s.trim().is_empty() {
            merged.driver = s.trim().to_string();
        }
    }
    if let Some(s) = cfg.get(config::METRIC_DB_DRIVER_KEY).and_then(Value::as_str) {
        merged.driver = s.to_string();
    }
    if let Some(s) = cfg.get(config::METRIC_DB_DSN_KEY).and_then(Value::as_str) {
        merged.dsn = s.to_string();
    }
    if let Some(s) = cfg.get(config::METRIC_TABLE_PREFIX_KEY).and_then(Value::as_str) {
        merged.table_prefix = s.to_string();
    }
    if let Some(v) = cfg.get(config::METRIC_MAX_OPEN_CONNS_KEY) {
        if let Some(n) = v.as_u64() {
            merged.max_open_conns = n as u32;
        } else if let Some(s) = v.as_str().and_then(|s| s.parse::<u32>().ok()) {
            merged.max_open_conns = s;
        }
    }
    if let Some(v) = cfg.get(config::METRIC_MAX_IDLE_CONNS_KEY) {
        if let Some(n) = v.as_u64() {
            merged.max_idle_conns = n as u32;
        } else if let Some(s) = v.as_str().and_then(|s| s.parse::<u32>().ok()) {
            merged.max_idle_conns = s;
        }
    }
    merged
}

async fn handle_edit_settings(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let mut cfg: Map<String, Value> =
        serde_json::from_value(req.params.clone().unwrap_or(json!({}))).map_err(|e| {
            JsonRpcError::new(
                INVALID_PARAMS,
                format!("Invalid or missing request body: {e}"),
                None,
            )
        })?;

    if HUMAN_SESSION_SETTING_KEYS.iter().any(|k| cfg.contains_key(*k)) {
        deny_api_key(meta)?;
    }

    if let Some(raw_time) = cfg.get(config::TRAFFIC_REPORT_TIME_KEY).cloned() {
        let Some(s) = raw_time.as_str() else {
            return Err(JsonRpcError::new(
                INVALID_PARAMS,
                "Traffic report time must be a string",
                None,
            ));
        };
        let norm = timeutil::normalize_traffic_report_time(s)
            .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
        cfg.insert(config::TRAFFIC_REPORT_TIME_KEY.into(), json!(norm));
    }

    if let Some(raw_ps) = cfg.get(config::ADMIN_DEFAULT_PAGE_SIZE_KEY).cloned() {
        let Some(n) = exact_int_in_range(
            &raw_ps,
            config::ADMIN_DEFAULT_PAGE_SIZE_MIN,
            config::ADMIN_DEFAULT_PAGE_SIZE_MAX,
        ) else {
            return Err(JsonRpcError::new(
                INVALID_PARAMS,
                format!(
                    "Admin default page size must be an integer between {} and {}",
                    config::ADMIN_DEFAULT_PAGE_SIZE_MIN,
                    config::ADMIN_DEFAULT_PAGE_SIZE_MAX
                ),
                None,
            ));
        };
        cfg.insert(config::ADMIN_DEFAULT_PAGE_SIZE_KEY.into(), json!(n));
    }

    if let Some(raw_step) = cfg.get(config::TRAFFIC_REMINDER_STEP_KEY).cloned() {
        let Some(n) = exact_int_in_range(&raw_step, 1, 100) else {
            return Err(JsonRpcError::new(
                INVALID_PARAMS,
                "Traffic reminder step must be an integer between 1 and 100",
                None,
            ));
        };
        cfg.insert(config::TRAFFIC_REMINDER_STEP_KEY.into(), json!(n));
    }

    if let Some(raw_routes) = cfg.get(config::NOTIFICATION_ROUTES_KEY).cloned() {
        let routes = crate::utils::message_sender::MessageSenderService::normalize_routes(
            &raw_routes,
        )
        .map_err(|e| {
            JsonRpcError::new(
                INVALID_PARAMS,
                format!("Invalid notification routes: {e}"),
                None,
            )
        })?;
        cfg.insert(config::NOTIFICATION_ROUTES_KEY.into(), json!(routes));
        cfg.insert(config::NOTIFICATION_ROUTES_MIGRATED_KEY.into(), json!(true));
    }

    if let Some(raw_digest) = cfg.get(config::NOTIFICATION_DIGEST_SECONDS_KEY).cloned() {
        let seconds =
            crate::utils::message_sender::MessageSenderService::normalize_digest_seconds(
                &raw_digest,
            )
            .map_err(|e| JsonRpcError::new(INVALID_PARAMS, e, None))?;
        cfg.insert(
            config::NOTIFICATION_DIGEST_SECONDS_KEY.into(),
            json!(seconds),
        );
    }

    if let Some(raw_ttl) = cfg.get(config::SESSION_TTL_SECONDS_KEY).cloned() {
        let Some(n) = exact_int_in_range(&raw_ttl, MIN_SESSION_TTL_SECONDS, MAX_SESSION_TTL_SECONDS)
        else {
            return Err(JsonRpcError::new(
                INVALID_PARAMS,
                "Session TTL must be an integer between 60 and 2592000 seconds",
                None,
            ));
        };
        cfg.insert(config::SESSION_TTL_SECONDS_KEY.into(), json!(n));
    }

    if let Some(raw_proxy) = cfg.get(config::GITHUB_PROXY_KEY).cloned() {
        let normalized = if raw_proxy.is_null() {
            String::new()
        } else if let Some(s) = raw_proxy.as_str() {
            themehttp::normalize_github_proxy(s).map_err(|err| {
                let msg = match err {
                    themehttp::ThemeHttpError::PrivateAddress => "代理地址不能是私有或保留地址",
                    themehttp::ThemeHttpError::UnsupportedScheme => "代理地址仅支持 HTTP 或 HTTPS",
                    _ => "代理地址无效",
                };
                JsonRpcError::new(INVALID_PARAMS, msg, None)
            })?
        } else {
            return Err(JsonRpcError::new(
                INVALID_PARAMS,
                "GitHub 代理地址必须是字符串",
                None,
            ));
        };
        cfg.insert(config::GITHUB_PROXY_KEY.into(), json!(normalized));
    }

    cfg.remove(config::LOW_RESOURCE_MODE_KEY);
    cfg.remove(config::SITE_FACTORY_DEFAULTS_KEY);
    cfg.remove(config::REDUCE_MOTION_KEY);
    cfg.remove(config::METRIC_DOWNSAMPLING_ENABLED_KEY);
    cfg.remove(config::AUTO_DISCOVERY_KEY_KEY);

    let previous_remote = state
        .config
        .get_bool_no_write(config::ALLOW_REMOTE_MANAGEMENT_KEY, false);
    let previous_mcp = state.config.get_bool_no_write(config::ALLOW_MCP_KEY, false);

    let touched_metric = METRIC_STORE_CONFIG_KEYS.iter().any(|k| cfg.contains_key(*k));
    if touched_metric {
        if let Some(Value::String(raw_dsn)) = cfg.get(config::METRIC_DB_DSN_KEY).cloned() {
            let trimmed = raw_dsn.trim().to_string();
            cfg.insert(config::METRIC_DB_DSN_KEY.into(), json!(trimmed));
            if let Some(drv) = infer_driver_from_dsn(&trimmed) {
                cfg.insert(config::METRIC_DB_DRIVER_KEY.into(), json!(drv.as_str()));
            }
        }
        let merged = merged_metric_config(state, &cfg);
        let resolved_drv =
            crate::database::metricstore::resolve_driver_from_config(&merged.driver, &merged.dsn);
        validate_metric_db_dsn(
            &state.db.data_dir,
            &state.db.db_path,
            resolved_drv.as_str(),
            &merged.dsn,
        )
        .map_err(|e| {
            JsonRpcError::new(INVALID_PARAMS, format!("Invalid metric_db_dsn: {e}"), None)
        })?;
        if state.metrics.get_store().is_some() {
            tokio::time::timeout(
                Duration::from_secs(15),
                state.metrics.test_connection(&merged),
            )
            .await
            .map_err(|_| {
                JsonRpcError::new(
                    INVALID_PARAMS,
                    "Metrics database connection test failed: timed out",
                    None,
                )
            })?
            .map_err(|e| {
                JsonRpcError::new(
                    INVALID_PARAMS,
                    format!("Metrics database connection test failed: {e}"),
                    None,
                )
            })?;
        }
    }

    // Check closing last sign-in method
    if cfg.contains_key(config::DISABLE_PASSWORD_LOGIN_KEY)
        || cfg.contains_key(config::OAUTH_ENABLED_KEY)
    {
        if meta.user_uuid.is_empty() {
            return Err(JsonRpcError::new(
                INTERNAL_ERROR,
                "Failed to read sign-in settings: missing signed-in account",
                None,
            ));
        }
        let mut avail = passkey::current_sign_in_availability(
            &state.db,
            &state.accounts,
            &state.config,
            &meta.user_uuid,
        )
        .map_err(|e| {
            JsonRpcError::new(
                INTERNAL_ERROR,
                format!("Failed to read sign-in settings: {e}"),
                None,
            )
        })?;
        if let Some(v) = cfg.get(config::DISABLE_PASSWORD_LOGIN_KEY) {
            avail.password_disabled = json_to_bool(v, avail.password_disabled);
        }
        if let Some(v) = cfg.get(config::OAUTH_ENABLED_KEY) {
            avail.oauth_enabled = json_to_bool(v, avail.oauth_enabled);
        }
        if avail.remaining() == 0 {
            return Err(JsonRpcError::new(
                INVALID_PARAMS,
                "At least one sign-in method must stay enabled",
                None,
            ));
        }
    }

    let previous = state.config.get_all().unwrap_or_default();
    state.config.set_many(&cfg).map_err(|e| {
        JsonRpcError::new(
            INTERNAL_ERROR,
            format!("Failed to update settings: {e}"),
            None,
        )
    })?;

    for change in auditlog::setting_changes(&previous, &cfg) {
        auditlog::event(
            &state.db,
            &meta.remote_ip,
            &meta.user_uuid,
            "info",
            &change.key,
            Some(&change.params),
        );
    }

    if cfg.contains_key(config::SESSION_TTL_SECONDS_KEY) {
        state
            .accounts
            .cap_legacy_session_expires(state.accounts.session_ttl())
            .map_err(|e| {
                JsonRpcError::new(
                    INTERNAL_ERROR,
                    format!("Failed to apply session timeout: {e}"),
                    None,
                )
            })?;
        if !meta.session_token.is_empty() {
            state
                .accounts
                .touch_session(&meta.session_token, &meta.user_agent, &meta.remote_ip)
                .map_err(|e| {
                    JsonRpcError::new(
                        INTERNAL_ERROR,
                        format!("Failed to refresh current session: {e}"),
                        None,
                    )
                })?;
        }
    }

    if let Some(raw) = cfg.get(config::ALLOW_REMOTE_MANAGEMENT_KEY) {
        if previous_remote && !json_to_bool(raw, false) {
            let removed = state.agent_hub.drain_remote_delivery(|| {
                state.remotectl.revoke_all();
                state.agent_hub.remove_all_v2_events_by_methods(&[
                    crate::protocol::v2::METHOD_AGENT_REMOTE,
                    crate::protocol::v2::METHOD_AGENT_EXEC,
                    crate::protocol::v2::METHOD_AGENT_MCP_EXEC,
                    crate::protocol::v2::METHOD_AGENT_MCP_FILE,
                    crate::protocol::v2::METHOD_AGENT_MCP_CANCEL,
                    crate::protocol::v2::METHOD_AGENT_MCP_RENEW,
                    crate::protocol::v2::METHOD_AGENT_MCP_REVOKE,
                ])
            });
            let cancel_err = crate::web::rpc_s4::cancel_undelivered_remote_exec(&state.db, &removed).err();
            let stop_err = state.scheduled_exec.stop_for_remote_off().err();
            match (cancel_err, stop_err) {
                (Some(ce), Some(se)) => {
                    return Err(JsonRpcError::new(
                        INTERNAL_ERROR,
                        format!("远程管理已关闭，但未能写入已取消任务结果: {ce}；未能停用定时任务: {se}"),
                        None,
                    ));
                }
                (Some(ce), None) => {
                    return Err(JsonRpcError::new(
                        INTERNAL_ERROR,
                        format!("远程管理已关闭，但未能写入已取消任务结果: {ce}"),
                        None,
                    ));
                }
                (None, Some(se)) => {
                    return Err(JsonRpcError::new(
                        INTERNAL_ERROR,
                        format!("远程管理已关闭，但未能停用定时任务: {se}"),
                        None,
                    ));
                }
                (None, None) => {}
            }
        }
    }
    if let Some(raw) = cfg.get(config::ALLOW_MCP_KEY) {
        if previous_mcp && !json_to_bool(raw, false) {
            state.mcp.drain_mcp_delivery();
        }
    }

    if touched_metric && state.metrics.get_store().is_some() {
        tokio::time::timeout(Duration::from_secs(30), state.metrics.reload())
            .await
            .map_err(|_| {
                JsonRpcError::new(
                    INTERNAL_ERROR,
                    "Settings saved but metrics database hot reload failed: timed out",
                    None,
                )
            })?
            .map_err(|e| {
                JsonRpcError::new(
                    INTERNAL_ERROR,
                    format!("Settings saved but metrics database hot reload failed: {e}"),
                    None,
                )
            })?;
    }

    Ok(Value::Null)
}

fn exact_int_in_range(val: &Value, min: i64, max: i64) -> Option<i64> {
    let n = if let Some(i) = val.as_i64() {
        i
    } else if let Some(f) = val.as_f64() {
        if !f.is_finite() || f.fract() != 0.0 {
            return None;
        }
        f as i64
    } else {
        return None;
    };
    if (min..=max).contains(&n) {
        Some(n)
    } else {
        None
    }
}

fn json_to_bool(val: &Value, fallback: bool) -> bool {
    match val {
        Value::Bool(b) => *b,
        Value::String(s) => s.trim().parse::<bool>().unwrap_or(fallback),
        _ => fallback,
    }
}

fn validate_metric_db_dsn(
    data_dir: &Path,
    main_db_path: &Path,
    driver: &str,
    raw_dsn: &str,
) -> Result<(), String> {
    let dsn = raw_dsn.trim();
    if dsn.is_empty() {
        return Ok(());
    }
    let mut decoded = dsn.to_string();
    for _ in 0..5 {
        if decoded.to_ascii_lowercase().contains("allowallfiles") {
            return Err("allowAllFiles is not permitted in metric_db_dsn".to_string());
        }
        let next = percent_encoding::percent_decode_str(&decoded)
            .decode_utf8_lossy()
            .into_owned();
        if next == decoded {
            break;
        }
        decoded = next;
    }
    if decoded.to_ascii_lowercase().contains("allowallfiles") {
        return Err("allowAllFiles is not permitted in metric_db_dsn".to_string());
    }
    if driver != "sqlite" {
        return Ok(());
    }
    if dsn.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("invalid SQLite path".to_string());
    }
    if dsn.contains('%') {
        return Err("percent-encoding is not permitted in SQLite metric_db_dsn".to_string());
    }
    let mut db_path = dsn;
    if db_path.len() >= 5 && db_path[..5].eq_ignore_ascii_case("file:") {
        db_path = &db_path[5..];
        if db_path.starts_with("//") {
            return Err("URI authority is not permitted in SQLite metric_db_dsn".to_string());
        }
    }
    if let Some((l, _)) = db_path.split_once('#') {
        db_path = l;
    }
    if let Some((l, _)) = db_path.split_once('?') {
        db_path = l;
    }
    db_path = db_path.trim();
    if db_path.is_empty() || db_path == ":memory:" {
        return Err("SQLite metric_db_dsn must point to a file inside ./data/".to_string());
    }
    if db_path.contains("..") {
        return Err("SQLite path cannot contain '..'".to_string());
    }
    let abs_data = fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    let candidate = if Path::new(db_path).is_absolute() {
        PathBuf::from(db_path)
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(db_path)
    };
    let abs_target = canonicalize_closest(&candidate);
    if !abs_target.starts_with(&abs_data) || abs_target == abs_data {
        return Err("SQLite metric_db_dsn must reside inside ./data/".to_string());
    }
    let base_lower = abs_target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if base_lower == "lite-instance.key" || base_lower.starts_with("lite.db") {
        return Err(
            "SQLite metric_db_dsn cannot target the main database or reserved files".to_string(),
        );
    }
    let abs_main = canonicalize_closest(main_db_path);
    let main_str = abs_main.to_string_lossy();
    let forbidden_main = [
        abs_main.clone(),
        PathBuf::from(format!("{main_str}-wal")),
        PathBuf::from(format!("{main_str}-shm")),
        PathBuf::from(format!("{main_str}-journal")),
        PathBuf::from(format!("{main_str}.restore")),
    ];
    if forbidden_main.iter().any(|p| *p == abs_target) {
        return Err(
            "SQLite metric_db_dsn cannot target the main database or reserved files".to_string(),
        );
    }
    Ok(())
}

fn canonicalize_closest(p: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(p) {
        return c;
    }
    let mut cur = p.to_path_buf();
    let mut tail = Vec::new();
    while let Some(name) = cur.file_name().map(|s| s.to_os_string()) {
        let Some(parent) = cur.parent() else { break };
        tail.push(name);
        cur = parent.to_path_buf();
        if let Ok(mut base) = fs::canonicalize(&cur) {
            for seg in tail.into_iter().rev() {
                base.push(seg);
            }
            return base;
        }
    }
    p.to_path_buf()
}

fn handle_get_logs(state: &AppState, req: &JsonRpcRequest) -> Result<Value, JsonRpcError> {
    let limit_raw = req
        .get_param_str("limit")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "100".to_string());
    let page_raw = req
        .get_param_str("page")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "1".to_string());
    let limit: i64 = limit_raw
        .parse()
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(|| JsonRpcError::new(INVALID_PARAMS, format!("Invalid limit: {limit_raw}"), None))?;
    let page: i64 = page_raw
        .parse()
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(|| JsonRpcError::new(INVALID_PARAMS, format!("Invalid page: {page_raw}"), None))?;
    let msg_type = req.get_param_str("msg_type").unwrap_or_default();
    let day = req.get_param_str("day").unwrap_or_default();
    let q = req.get_param_str("q").unwrap_or_default();

    let (logs, total, facets) = auditlog::query_admin_logs(
        &state.db,
        &AdminLogQuery {
            limit,
            page,
            types: auditlog::parse_csv(&msg_type),
            days: auditlog::parse_csv(&day),
            search: q,
        },
    )
    .map_err(|e| {
        JsonRpcError::new(
            INTERNAL_ERROR,
            format!("Failed to retrieve logs: {e}"),
            None,
        )
    })?;
    Ok(json!({
        "logs": logs,
        "total": total,
        "types": facets.types,
        "days": facets.days,
    }))
}

// --- Database Status & Maintenance ---

#[derive(Debug, Clone, Serialize)]
pub struct DatabaseFileSizes {
    pub database: i64,
    pub wal: i64,
    pub shm: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DatabaseDigestHandoffStatus {
    pub metric: String,
    pub reason: String,
    pub at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DatabaseRuntimeStatus {
    pub compacting: bool,
    pub current_metric: String,
    pub progress: usize,
    pub total: usize,
    pub cycle_written: usize,
    pub cycle_started_at: Option<DateTime<Utc>>,
    pub last_step_at: Option<DateTime<Utc>>,
    pub last_cycle_completed_at: Option<DateTime<Utc>>,
    pub checkpoint_applicable: bool,
    pub last_checkpoint_attempt_at: Option<DateTime<Utc>>,
    pub last_checkpoint_success_at: Option<DateTime<Utc>>,
    pub next_checkpoint_at: Option<DateTime<Utc>>,
    pub checkpoint_pending: bool,
    pub consecutive_checkpoint_failures: i64,
    pub consecutive_cycle_failures: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_error: String,
    pub digest_handoff_deferred: Vec<DatabaseDigestHandoffStatus>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DatabaseStorageStatus {
    pub driver: String,
    pub location: String,
    pub size: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files: Option<DatabaseFileSizes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime: Option<DatabaseRuntimeStatus>,
    pub action: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DatabaseStatusResponse {
    #[serde(rename = "type")]
    pub db_type: String,
    pub size: i64,
    pub main: DatabaseStorageStatus,
    pub monitoring: DatabaseStorageStatus,
    pub local_total: Option<i64>,
}

#[derive(Serialize)]
struct DatabaseMaintenanceResult {
    driver: String,
    action: String,
    before: Option<i64>,
    after: Option<i64>,
    success: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    error: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    size_error: String,
}

fn main_db_status(state: &AppState) -> DatabaseStorageStatus {
    match state.db.storage_files() {
        Ok(f) => DatabaseStorageStatus {
            driver: "sqlite".into(),
            location: "local".into(),
            size: Some(f.total()),
            files: Some(DatabaseFileSizes {
                database: f.database,
                wal: f.wal,
                shm: f.shm,
            }),
            runtime: None,
            action: "vacuum".into(),
            error: String::new(),
        },
        Err(e) => DatabaseStorageStatus {
            driver: "sqlite".into(),
            location: "local".into(),
            size: None,
            files: None,
            runtime: None,
            action: "vacuum".into(),
            error: e,
        },
    }
}

fn build_database_runtime_status(
    driver: crate::metric::Driver,
    rt: crate::database::metricstore::RuntimeStatus,
) -> DatabaseRuntimeStatus {
    let checkpoint_applicable = driver == crate::metric::Driver::SQLite;
    DatabaseRuntimeStatus {
        compacting: rt.compacting,
        current_metric: rt.current_metric,
        progress: rt.progress,
        total: rt.total,
        cycle_written: rt.cycle_written,
        cycle_started_at: rt.cycle_started_at,
        last_step_at: rt.last_step_at,
        last_cycle_completed_at: rt.last_cycle_completed_at,
        checkpoint_applicable,
        last_checkpoint_attempt_at: if checkpoint_applicable {
            rt.last_checkpoint_attempt_at
        } else {
            None
        },
        last_checkpoint_success_at: if checkpoint_applicable {
            rt.last_checkpoint_success_at
        } else {
            None
        },
        next_checkpoint_at: if checkpoint_applicable {
            rt.next_checkpoint_at
        } else {
            None
        },
        checkpoint_pending: rt.checkpoint_pending,
        consecutive_checkpoint_failures: rt.consecutive_checkpoint_failures,
        consecutive_cycle_failures: rt.consecutive_cycle_failures,
        last_error: rt.last_error,
        digest_handoff_deferred: rt
            .digest_handoff_deferred
            .into_iter()
            .map(|d| DatabaseDigestHandoffStatus {
                metric: d.metric,
                reason: d.reason,
                at: Some(d.at),
            })
            .collect(),
    }
}

async fn monitoring_db_status(state: &AppState) -> DatabaseStorageStatus {
    if state.metrics.get_store().is_some() {
        match state.metrics.inspect_storage().await {
            Ok(info) => {
                let location = if info.driver == crate::metric::Driver::SQLite {
                    "local".to_string()
                } else {
                    "external".to_string()
                };
                let runtime = Some(build_database_runtime_status(
                    info.driver,
                    state.metrics.get_runtime_status(),
                ));
                return DatabaseStorageStatus {
                    driver: info.driver.as_str().to_string(),
                    location,
                    size: Some(info.size),
                    files: info.files.map(|f| DatabaseFileSizes {
                        database: f.database,
                        wal: f.wal,
                        shm: f.shm,
                    }),
                    runtime,
                    action: info.action.as_str().to_string(),
                    error: String::new(),
                };
            }
            Err(e) => {
                let cfg = state.metrics.load_config();
                let drv = crate::database::metricstore::resolve_driver_from_config(
                    &cfg.driver,
                    &cfg.dsn,
                );
                return DatabaseStorageStatus {
                    driver: drv.as_str().to_string(),
                    location: if drv == crate::metric::Driver::SQLite {
                        "local".into()
                    } else {
                        "external".into()
                    },
                    size: None,
                    files: None,
                    runtime: Some(build_database_runtime_status(
                        drv,
                        state.metrics.get_runtime_status(),
                    )),
                    action: drv.maintenance_action().as_str().to_string(),
                    error: e,
                };
            }
        }
    }

    // Fallback before async MetricStore initialization (e.g. unit tests)
    let driver = state
        .config
        .get_string_no_write(config::METRIC_DB_DRIVER_KEY, "sqlite");
    let dsn = state
        .config
        .get_string_no_write(config::METRIC_DB_DSN_KEY, "");
    if driver == "sqlite" {
        let path_str = if dsn.trim().is_empty() {
            state
                .db
                .data_dir
                .join("metrics.db")
                .to_string_lossy()
                .to_string()
        } else {
            dsn.trim().to_string()
        };
        match crate::database::dbcore::sqlite_file_set_sizes(Path::new(&path_str)) {
            Ok(f) => DatabaseStorageStatus {
                driver,
                location: "local".into(),
                size: Some(f.total()),
                files: Some(DatabaseFileSizes {
                    database: f.database,
                    wal: f.wal,
                    shm: f.shm,
                }),
                runtime: None,
                action: "vacuum".into(),
                error: String::new(),
            },
            Err(e) => DatabaseStorageStatus {
                driver,
                location: "local".into(),
                size: None,
                files: None,
                runtime: None,
                action: "vacuum".into(),
                error: e,
            },
        }
    } else {
        DatabaseStorageStatus {
            driver,
            location: "external".into(),
            size: None,
            files: None,
            runtime: None,
            action: "optimize".into(),
            error: "metric store not initialized".into(),
        }
    }
}

pub async fn build_database_status(state: &AppState) -> DatabaseStatusResponse {
    let main = main_db_status(state);
    let monitoring = monitoring_db_status(state).await;
    let legacy_size = main.size.unwrap_or(0);
    let local_total = if main.location == "local"
        && monitoring.location == "local"
        && main.size.is_some()
        && monitoring.size.is_some()
    {
        Some(main.size.unwrap() + monitoring.size.unwrap())
    } else {
        None
    };
    DatabaseStatusResponse {
        db_type: main.driver.clone(),
        size: legacy_size,
        main,
        monitoring,
        local_total,
    }
}

async fn handle_get_database_size(state: &AppState) -> Result<Value, JsonRpcError> {
    let status = build_database_status(state).await;
    Ok(serde_json::to_value(status).unwrap_or(Value::Null))
}

async fn handle_vacuum_database(
    state: &AppState,
    meta: &ContextMeta,
) -> Result<Value, JsonRpcError> {
    let Ok(_guard) = state.db_maintenance_mu.try_lock() else {
        return Err(JsonRpcError::new(
            INTERNAL_ERROR,
            "database maintenance is already in progress",
            None,
        ));
    };

    let main_before = main_db_status(state);
    let mut main_res = DatabaseMaintenanceResult {
        driver: main_before.driver,
        action: main_before.action,
        before: main_before.size,
        after: None,
        success: false,
        error: String::new(),
        size_error: if main_before.error.is_empty() {
            String::new()
        } else {
            format!("before: {}", main_before.error)
        },
    };
    match state.db.reclaim_space() {
        Ok(()) => main_res.success = true,
        Err(e) => main_res.error = e,
    }
    match state.db.storage_size() {
        Ok(sz) => main_res.after = Some(sz),
        Err(e) => {
            if !main_res.size_error.is_empty() {
                main_res.size_error.push_str("; ");
            }
            main_res.size_error.push_str(&format!("after: {e}"));
        }
    }

    let mon_res = if state.metrics.get_store().is_some() {
        match state.metrics.reclaim_space().await {
            Ok(m) => {
                let mut size_error = String::new();
                if let Some(ref be) = m.before_size_error {
                    size_error.push_str(&format!("before: {be}"));
                }
                if let Some(ref ae) = m.after_size_error {
                    if !size_error.is_empty() {
                        size_error.push_str("; ");
                    }
                    size_error.push_str(&format!("after: {ae}"));
                }
                DatabaseMaintenanceResult {
                    driver: m.driver.as_str().to_string(),
                    action: m.action.as_str().to_string(),
                    before: if m.before_size_error.is_none() {
                        Some(m.before)
                    } else {
                        None
                    },
                    after: if m.after_size_error.is_none() {
                        Some(m.after)
                    } else {
                        None
                    },
                    success: true,
                    error: String::new(),
                    size_error,
                }
            }
            Err(e) => {
                let mon_st = monitoring_db_status(state).await;
                DatabaseMaintenanceResult {
                    driver: mon_st.driver,
                    action: mon_st.action,
                    before: mon_st.size,
                    after: mon_st.size,
                    success: false,
                    error: e,
                    size_error: String::new(),
                }
            }
        }
    } else {
        let mon_before = monitoring_db_status(state).await;
        DatabaseMaintenanceResult {
            driver: mon_before.driver,
            action: mon_before.action,
            before: mon_before.size,
            after: mon_before.size,
            success: mon_before.error.is_empty() || mon_before.error.contains("does not exist"),
            error: if mon_before.error.contains("does not exist") {
                String::new()
            } else {
                mon_before.error
            },
            size_error: String::new(),
        }
    };

    let all_succeeded = main_res.success && mon_res.success;
    let (level, key) = if all_succeeded {
        ("warn", "audit.database_reclaim")
    } else {
        ("error", "audit.database_reclaim_error")
    };
    auditlog::event(&state.db, &meta.remote_ip, &meta.user_uuid, level, key, None);

    let before_val = main_res.before.unwrap_or(0);
    let after_val = main_res.after.unwrap_or(0);
    Ok(json!({
        "before": before_val,
        "after": after_val,
        "size": after_val,
        "all_succeeded": all_succeeded,
        "main": main_res,
        "monitoring": mon_res,
    }))
}

// --- xterm.js Settings ---

const DEFAULT_XTERM_FONT_FAMILY: &str = "'Cascadia Mono', 'Noto Sans SC', monospace";
const DEFAULT_XTERM_FONT_SIZE: i64 = 16;
const DEFAULT_XTERM_SCROLLBACK: i64 = 5000;
const DEFAULT_XTERM_PADDING: i64 = 16;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct XtermJsSettings {
    terminal_options: Option<TerminalOptions>,
    terminal_padding: Option<i64>,
    #[serde(default)]
    transparent_background: bool,
    #[serde(default)]
    custom_css: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TerminalOptions {
    cursor_blink: Option<bool>,
    convert_eol: Option<bool>,
    #[serde(default)]
    font_family: String,
    #[serde(default)]
    font_size: i64,
    mac_option_is_meta: Option<bool>,
    scrollback: Option<i64>,
    theme: Option<XtermThemeConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct XtermThemeConfig {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    foreground: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    background: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    cursor: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    cursor_accent: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    selection_foreground: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    selection_background: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    selection_inactive_background: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    black: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    red: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    green: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    yellow: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    blue: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    magenta: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    cyan: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    white: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    bright_black: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    bright_red: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    bright_green: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    bright_yellow: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    bright_blue: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    bright_magenta: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    bright_cyan: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    bright_white: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    extended_ansi: Vec<String>,
}

fn default_xtermjs_settings() -> XtermJsSettings {
    XtermJsSettings {
        terminal_options: Some(TerminalOptions {
            cursor_blink: Some(true),
            convert_eol: Some(true),
            font_family: DEFAULT_XTERM_FONT_FAMILY.into(),
            font_size: DEFAULT_XTERM_FONT_SIZE,
            mac_option_is_meta: Some(true),
            scrollback: Some(DEFAULT_XTERM_SCROLLBACK),
            theme: None,
        }),
        terminal_padding: Some(DEFAULT_XTERM_PADDING),
        transparent_background: false,
        custom_css: String::new(),
    }
}

fn normalize_xtermjs_settings(input: XtermJsSettings) -> Result<XtermJsSettings, String> {
    let mut out = default_xtermjs_settings();
    if let Some(opts) = input.terminal_options {
        let theme = normalize_xterm_theme(opts.theme)?;
        out.terminal_options = Some(TerminalOptions {
            cursor_blink: Some(opts.cursor_blink.unwrap_or(true)),
            convert_eol: Some(opts.convert_eol.unwrap_or(true)),
            font_family: if opts.font_family.trim().is_empty() {
                DEFAULT_XTERM_FONT_FAMILY.into()
            } else {
                opts.font_family.trim().to_string()
            },
            font_size: if opts.font_size >= 1 {
                opts.font_size
            } else {
                DEFAULT_XTERM_FONT_SIZE
            },
            mac_option_is_meta: Some(opts.mac_option_is_meta.unwrap_or(true)),
            scrollback: Some(match opts.scrollback {
                Some(s) if s >= 0 => s,
                _ => DEFAULT_XTERM_SCROLLBACK,
            }),
            theme,
        });
    }
    if let Some(p) = input.terminal_padding {
        if p >= 0 {
            out.terminal_padding = Some(p);
        }
    }
    out.transparent_background = input.transparent_background;
    out.custom_css = input.custom_css;
    Ok(out)
}

fn normalize_xterm_theme(input: Option<XtermThemeConfig>) -> Result<Option<XtermThemeConfig>, String> {
    let Some(t) = input else {
        return Ok(None);
    };
    let mut cleaned = XtermThemeConfig {
        foreground: t.foreground.trim().to_string(),
        background: t.background.trim().to_string(),
        cursor: t.cursor.trim().to_string(),
        cursor_accent: t.cursor_accent.trim().to_string(),
        selection_foreground: t.selection_foreground.trim().to_string(),
        selection_background: t.selection_background.trim().to_string(),
        selection_inactive_background: t.selection_inactive_background.trim().to_string(),
        black: t.black.trim().to_string(),
        red: t.red.trim().to_string(),
        green: t.green.trim().to_string(),
        yellow: t.yellow.trim().to_string(),
        blue: t.blue.trim().to_string(),
        magenta: t.magenta.trim().to_string(),
        cyan: t.cyan.trim().to_string(),
        white: t.white.trim().to_string(),
        bright_black: t.bright_black.trim().to_string(),
        bright_red: t.bright_red.trim().to_string(),
        bright_green: t.bright_green.trim().to_string(),
        bright_yellow: t.bright_yellow.trim().to_string(),
        bright_blue: t.bright_blue.trim().to_string(),
        bright_magenta: t.bright_magenta.trim().to_string(),
        bright_cyan: t.bright_cyan.trim().to_string(),
        bright_white: t.bright_white.trim().to_string(),
        extended_ansi: Vec::new(),
    };
    for e in t.extended_ansi {
        let s = e.trim();
        if s.is_empty() {
            return Err("extendedAnsi must not contain empty strings".to_string());
        }
        cleaned.extended_ansi.push(s.to_string());
    }
    let all_empty = [
        &cleaned.foreground,
        &cleaned.background,
        &cleaned.cursor,
        &cleaned.cursor_accent,
        &cleaned.selection_foreground,
        &cleaned.selection_background,
        &cleaned.selection_inactive_background,
        &cleaned.black,
        &cleaned.red,
        &cleaned.green,
        &cleaned.yellow,
        &cleaned.blue,
        &cleaned.magenta,
        &cleaned.cyan,
        &cleaned.white,
        &cleaned.bright_black,
        &cleaned.bright_red,
        &cleaned.bright_green,
        &cleaned.bright_yellow,
        &cleaned.bright_blue,
        &cleaned.bright_magenta,
        &cleaned.bright_cyan,
        &cleaned.bright_white,
    ]
    .iter()
    .all(|s| s.is_empty())
        && cleaned.extended_ansi.is_empty();
    if all_empty {
        Ok(None)
    } else {
        Ok(Some(cleaned))
    }
}

fn handle_get_xtermjs(state: &AppState) -> Result<Value, JsonRpcError> {
    let def = default_xtermjs_settings();
    let stored = match state
        .config
        .get_as::<XtermJsSettings>(config::XTERMJS_SETTINGS_KEY, Some(def.clone()))
    {
        Ok(s) => s,
        Err(_) => {
            let _ = state.config.set(config::XTERMJS_SETTINGS_KEY, &def);
            def
        }
    };
    let norm = normalize_xtermjs_settings(stored).map_err(|e| {
        JsonRpcError::new(
            INTERNAL_ERROR,
            format!("Failed to get xtermjs settings: {e}"),
            None,
        )
    })?;
    Ok(serde_json::to_value(norm).unwrap_or(Value::Null))
}

fn handle_set_xtermjs(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let input: XtermJsSettings =
        serde_json::from_value(req.params.clone().unwrap_or(json!({}))).map_err(|e| {
            JsonRpcError::new(
                INVALID_PARAMS,
                format!("Invalid or missing request body: {e}"),
                None,
            )
        })?;
    let norm = normalize_xtermjs_settings(input).map_err(|e| {
        JsonRpcError::new(INVALID_PARAMS, format!("Invalid xtermjs settings: {e}"), None)
    })?;
    state
        .config
        .set(config::XTERMJS_SETTINGS_KEY, &norm)
        .map_err(|e| {
            JsonRpcError::new(
                INTERNAL_ERROR,
                format!("Failed to save settings: {e}"),
                None,
            )
        })?;
    auditlog::event(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "info",
        "audit.xterm_update",
        None,
    );
    Ok(serde_json::to_value(norm).unwrap_or(Value::Null))
}

// --- Dashboard Settings ---

const DASHBOARD_DEFAULT_TIMEZONE: &str = "Asia/Shanghai";
const DASHBOARD_GRID_COLUMNS: i64 = 12;

const DASHBOARD_MODULE_ORDER: &[&str] = &[
    "server_status",
    "traffic_summary",
    "traffic_30d_summary",
    "storage_summary",
    "cost_center",
    "resource_ranking",
    "daily_traffic_ranking",
    "latency_ranking",
    "latency_jitter_ranking",
    "packet_loss_ranking",
    "latency_trend",
    "traffic_trend",
    "billing_trend",
    "return_route",
    "alerts",
    "renewal_calendar",
    "storage_detail",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DashboardModuleSetting {
    #[serde(default)]
    id: String,
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    span: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DashboardSettings {
    #[serde(default)]
    preset: String,
    #[serde(default)]
    modules: Vec<DashboardModuleSetting>,
    #[serde(default)]
    refresh_seconds: i64,
    #[serde(default)]
    chart_refresh_seconds: i64,
    #[serde(default)]
    ranking_limit: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    layout_columns: i64,
    #[serde(default)]
    timezone: String,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

fn default_module_span(id: &str) -> i64 {
    match id {
        "server_status"
        | "traffic_summary"
        | "traffic_30d_summary"
        | "storage_summary"
        | "cost_center" => 3,
        "resource_ranking" | "latency_trend" => 12,
        "renewal_calendar" => 4,
        _ => 6,
    }
}

fn dashboard_settings_for_preset(preset: &str) -> DashboardSettings {
    let (resolved_preset, enabled_ids, refresh, chart_refresh): (&str, &[&str], i64, i64) = match preset {
        "network" => (
            "network",
            &[
                "server_status",
                "traffic_summary",
                "storage_summary",
                "cost_center",
                "latency_trend",
                "daily_traffic_ranking",
                "latency_ranking",
                "latency_jitter_ranking",
                "packet_loss_ranking",
                "traffic_trend",
                "billing_trend",
                "return_route",
                "alerts",
            ],
            30,
            60,
        ),
        "resources" => (
            "resources",
            &[
                "server_status",
                "storage_summary",
                "cost_center",
                "resource_ranking",
                "alerts",
                "storage_detail",
            ],
            30,
            120,
        ),
        "traffic" => (
            "traffic",
            &[
                "server_status",
                "traffic_summary",
                "storage_summary",
                "cost_center",
                "daily_traffic_ranking",
                "alerts",
                "traffic_trend",
                "billing_trend",
            ],
            60,
            120,
        ),
        "operations" => (
            "operations",
            &[
                "server_status",
                "traffic_summary",
                "storage_summary",
                "cost_center",
                "alerts",
                "return_route",
                "resource_ranking",
                "storage_detail",
                "latency_ranking",
                "latency_jitter_ranking",
                "packet_loss_ranking",
            ],
            30,
            120,
        ),
        "lite" => (
            "lite",
            &[
                "server_status",
                "storage_summary",
                "cost_center",
                "resource_ranking",
                "alerts",
                "storage_detail",
            ],
            60,
            120,
        ),
        _ => (
            "overview",
            &[
                "server_status",
                "traffic_summary",
                "storage_summary",
                "cost_center",
                "latency_trend",
                "traffic_trend",
                "billing_trend",
                "return_route",
                "alerts",
                "renewal_calendar",
                "storage_detail",
            ],
            30,
            30,
        ),
    };
    let mut enabled_set = HashSet::new();
    let mut modules = Vec::with_capacity(DASHBOARD_MODULE_ORDER.len());
    for &id in enabled_ids {
        enabled_set.insert(id);
        modules.push(DashboardModuleSetting {
            id: id.into(),
            enabled: true,
            span: default_module_span(id),
        });
    }
    for &id in DASHBOARD_MODULE_ORDER {
        if !enabled_set.contains(id) {
            modules.push(DashboardModuleSetting {
                id: id.into(),
                enabled: false,
                span: default_module_span(id),
            });
        }
    }
    DashboardSettings {
        preset: resolved_preset.into(),
        modules,
        refresh_seconds: refresh,
        chart_refresh_seconds: chart_refresh,
        ranking_limit: 5,
        layout_columns: DASHBOARD_GRID_COLUMNS,
        timezone: DASHBOARD_DEFAULT_TIMEZONE.into(),
    }
}

pub fn load_dashboard_timezone(state: &AppState) -> chrono_tz::Tz {
    let ds = load_dashboard_settings(state);
    timeutil::parse_timezone(&ds.timezone)
}

fn load_dashboard_settings(state: &AppState) -> DashboardSettings {
    let fallback = dashboard_settings_for_preset("overview");
    let Ok(stored) = state
        .config
        .get_as::<DashboardSettings>(config::DASHBOARD_SETTINGS_KEY, Some(fallback.clone()))
    else {
        return fallback;
    };
    normalize_dashboard_settings(stored, false).unwrap_or(fallback)
}

fn normalize_dashboard_settings(
    input: DashboardSettings,
    strict: bool,
) -> Result<DashboardSettings, String> {
    let defaults = dashboard_settings_for_preset("overview");
    let tz = {
        let trimmed = input.timezone.trim();
        if trimmed.is_empty() {
            DASHBOARD_DEFAULT_TIMEZONE.to_string()
        } else if timeutil::is_valid_timezone(trimmed) {
            trimmed.to_string()
        } else if strict {
            return Err(format!("unknown timezone \"{trimmed}\""));
        } else {
            DASHBOARD_DEFAULT_TIMEZONE.to_string()
        }
    };

    let mut preset = input.preset.trim().to_string();
    if preset.is_empty() {
        preset = defaults.preset.clone();
    }
    let valid_presets = [
        "overview",
        "network",
        "resources",
        "traffic",
        "operations",
        "lite",
        "custom",
    ];
    if !valid_presets.contains(&preset.as_str()) {
        if strict {
            return Err(format!("unknown preset \"{preset}\""));
        }
        preset = "custom".into();
    }

    if preset != "custom" {
        if strict {
            if input.refresh_seconds != 0 && !matches!(input.refresh_seconds, 15 | 30 | 60 | 120) {
                return Err("refresh_seconds must be 15, 30, 60, or 120".into());
            }
            if input.chart_refresh_seconds != 0
                && !matches!(input.chart_refresh_seconds, 15 | 30 | 60 | 120)
            {
                return Err("chart_refresh_seconds must be 15, 30, 60, or 120".into());
            }
            if input.ranking_limit != 0 && !matches!(input.ranking_limit, 5 | 10 | 15 | 20) {
                return Err("ranking_limit must be 5, 10, 15, or 20".into());
            }
        }
        let mut out = dashboard_settings_for_preset(&preset);
        out.timezone = tz;
        return Ok(out);
    }

    let mut modules = if input.modules.is_empty() {
        defaults.modules.clone()
    } else {
        let mut seen = HashSet::new();
        let mut list = Vec::with_capacity(DASHBOARD_MODULE_ORDER.len());
        for mut m in input.modules {
            m.id = m.id.trim().to_string();
            if !DASHBOARD_MODULE_ORDER.contains(&m.id.as_str()) {
                if strict {
                    return Err(format!("unknown module \"{}\"", m.id));
                }
                continue;
            }
            if !seen.insert(m.id.clone()) {
                if strict {
                    return Err(format!("duplicate module \"{}\"", m.id));
                }
                continue;
            }
            if m.span == 0 {
                m.span = default_module_span(&m.id);
            } else {
                if input.layout_columns != DASHBOARD_GRID_COLUMNS && matches!(m.span, 2 | 3 | 6) {
                    m.span *= 2;
                }
                if !matches!(m.span, 3 | 4 | 6 | 12) {
                    if strict {
                        return Err(format!("module \"{}\" span must be 3, 4, 6, or 12", m.id));
                    }
                    m.span = default_module_span(&m.id);
                }
            }
            list.push(m);
        }
        let had_cost = seen.contains("cost_center");
        let had_t30 = seen.contains("traffic_30d_summary");
        for &id in DASHBOARD_MODULE_ORDER {
            if !seen.contains(id) && id != "cost_center" && id != "traffic_30d_summary" {
                list.push(DashboardModuleSetting {
                    id: id.into(),
                    enabled: id == "renewal_calendar",
                    span: default_module_span(id),
                });
            }
        }
        if !had_t30 {
            let idx = list
                .iter()
                .position(|m| m.id == "traffic_summary")
                .map(|i| i + 1)
                .unwrap_or(list.len());
            list.insert(
                idx,
                DashboardModuleSetting {
                    id: "traffic_30d_summary".into(),
                    enabled: false,
                    span: default_module_span("traffic_30d_summary"),
                },
            );
        }
        if !had_cost {
            let idx = list
                .iter()
                .position(|m| m.id == "storage_summary")
                .map(|i| i + 1)
                .unwrap_or(list.len());
            list.insert(
                idx,
                DashboardModuleSetting {
                    id: "cost_center".into(),
                    enabled: false,
                    span: default_module_span("cost_center"),
                },
            );
        }
        enable_new_cost_center_module(&mut list, !had_cost);
        list
    };

    if !modules.iter().any(|m| m.enabled) {
        if strict {
            return Err("at least one module must be enabled".into());
        }
        if let Some(first) = modules.first_mut() {
            first.enabled = true;
        }
    }

    let refresh = if matches!(input.refresh_seconds, 15 | 30 | 60 | 120) {
        input.refresh_seconds
    } else if strict && input.refresh_seconds != 0 {
        return Err("refresh_seconds must be 15, 30, 60, or 120".into());
    } else {
        defaults.refresh_seconds
    };
    let raw_chart = if !strict && input.chart_refresh_seconds == 300 {
        120
    } else {
        input.chart_refresh_seconds
    };
    let chart_refresh = if matches!(raw_chart, 15 | 30 | 60 | 120) {
        raw_chart
    } else if strict && raw_chart != 0 {
        return Err("chart_refresh_seconds must be 15, 30, 60, or 120".into());
    } else {
        defaults.chart_refresh_seconds
    };
    let ranking = if matches!(input.ranking_limit, 5 | 10 | 15 | 20) {
        input.ranking_limit
    } else if strict && input.ranking_limit != 0 {
        return Err("ranking_limit must be 5, 10, 15, or 20".into());
    } else {
        defaults.ranking_limit
    };

    Ok(DashboardSettings {
        preset,
        modules,
        refresh_seconds: refresh,
        chart_refresh_seconds: chart_refresh,
        ranking_limit: ranking,
        layout_columns: DASHBOARD_GRID_COLUMNS,
        timezone: tz,
    })
}

fn enable_new_cost_center_module(modules: &mut [DashboardModuleSetting], newly_inserted: bool) {
    let mut summary_on = 0usize;
    let mut legacy_thirds = 0usize;
    let mut cost_index: Option<usize> = None;
    for (i, m) in modules.iter().enumerate() {
        if m.id == "cost_center" {
            cost_index = Some(i);
        }
        if matches!(
            m.id.as_str(),
            "server_status" | "traffic_summary" | "storage_summary"
        ) {
            if m.enabled {
                summary_on += 1;
            }
            if m.span == 4 {
                legacy_thirds += 1;
            }
        }
    }
    let Some(idx) = cost_index else {
        return;
    };
    if modules[idx].enabled || summary_on < 3 {
        return;
    }
    if !newly_inserted && legacy_thirds < 3 {
        return;
    }
    modules[idx].enabled = true;
    for m in modules.iter_mut() {
        if matches!(
            m.id.as_str(),
            "server_status"
                | "traffic_summary"
                | "traffic_30d_summary"
                | "storage_summary"
                | "cost_center"
        ) && (m.span == 3 || m.span == 4)
        {
            m.span = 3;
        }
    }
}

fn handle_set_dashboard_settings(
    state: &AppState,
    meta: &ContextMeta,
    req: &JsonRpcRequest,
) -> Result<Value, JsonRpcError> {
    let input: DashboardSettings =
        serde_json::from_value(req.params.clone().unwrap_or(json!({}))).map_err(|e| {
            JsonRpcError::new(
                INVALID_PARAMS,
                format!("Invalid dashboard settings: {e}"),
                None,
            )
        })?;
    let norm = normalize_dashboard_settings(input, true).map_err(|e| {
        JsonRpcError::new(
            INVALID_PARAMS,
            format!("Invalid dashboard settings: {e}"),
            None,
        )
    })?;
    state
        .config
        .set(config::DASHBOARD_SETTINGS_KEY, &norm)
        .map_err(|e| {
            JsonRpcError::new(
                INTERNAL_ERROR,
                format!("Failed to save dashboard settings: {e}"),
                None,
            )
        })?;
    auditlog::event(
        &state.db,
        &meta.remote_ip,
        &meta.user_uuid,
        "info",
        "audit.dashboard_update",
        None,
    );
    Ok(serde_json::to_value(norm).unwrap_or(Value::Null))
}

// Keep unused imports clean if needed
#[allow(dead_code)]
fn _keep_imports() {
    let _: Option<DateTime<Utc>> = None;
    let _: Option<AxumPath<String>> = None;
    let _: Option<Query<HashMap<String, String>>> = None;
    let _ = header::CONTENT_TYPE;
}
