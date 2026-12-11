use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use subtle::ConstantTimeEq;
use url::Url;

use crate::database::config::{self, ConfigEvent, ConfigStore};
use crate::utils::requestscheme;
use crate::web::state::AppState;

pub struct CorsController {
    state: RwLock<(bool, String)>,
}

impl CorsController {
    pub fn new(enabled: bool, allowed_origins: String) -> Arc<Self> {
        Arc::new(Self {
            state: RwLock::new((enabled, allowed_origins)),
        })
    }

    pub fn update(&self, event: &ConfigEvent) -> bool {
        let mut guard = self.state.write().unwrap();
        let mut changed = false;
        if let Some(enabled) = event.get_changed_as::<bool>(config::CORS_ORIGIN_CHECK_ENABLED_KEY) {
            guard.0 = enabled;
            changed = true;
        }
        if let Some(origins) = event.get_changed_as::<String>(config::CORS_ALLOWED_ORIGINS_KEY) {
            guard.1 = origins;
            changed = true;
        }
        changed
    }

    pub fn snapshot(&self) -> (bool, String) {
        self.state.read().unwrap().clone()
    }
}

pub async fn cors_middleware(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let path = req.uri().path();
    if path != "/api" && !path.starts_with("/api/") {
        return next.run(req).await;
    }

    let (enabled, allowed_origins) = state.cors.snapshot();
    if !enabled {
        return next.run(req).await;
    }

    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let headers = req.headers();
    let method = req.method().clone();
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    let mut allow_origin = String::new();
    let mut allow_credentials = false;

    if !origin.is_empty() {
        if origin_matches_request(&origin, headers, peer) {
            allow_origin = origin.clone();
            allow_credentials = true;
        } else {
            let (explicit_allow, wildcard_allow) =
                match_origin_allowlist(&origin, &allowed_origins);
            if explicit_allow {
                allow_origin = origin.clone();
                allow_credentials = true;
            } else if is_api_key_request(headers, &state.config) {
                allow_origin = origin.clone();
                allow_credentials = false;
            } else if wildcard_allow {
                allow_origin = "*".to_string();
                allow_credentials = false;
            } else if is_authorization_preflight(&method, headers) {
                allow_origin = origin.clone();
                allow_credentials = false;
            }
        }
    }

    if method == Method::OPTIONS {
        let mut resp = if !allow_origin.is_empty() {
            StatusCode::NO_CONTENT.into_response()
        } else {
            StatusCode::FORBIDDEN.into_response()
        };
        if !allow_origin.is_empty() {
            apply_cors_headers(resp.headers_mut(), &allow_origin, allow_credentials);
        }
        return resp;
    }

    if !origin.is_empty() && allow_origin.is_empty() {
        return StatusCode::FORBIDDEN.into_response();
    }

    let mut resp = next.run(req).await;
    if !allow_origin.is_empty() {
        apply_cors_headers(resp.headers_mut(), &allow_origin, allow_credentials);
    }
    resp
}

fn apply_cors_headers(headers: &mut HeaderMap, allow_origin: &str, allow_credentials: bool) {
    if let Ok(v) = HeaderValue::from_str(allow_origin) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, v);
    }
    if allow_origin != "*" {
        headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    }
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Origin, Content-Length, Content-Type, Authorization, Accept, X-CSRF-Token, X-Requested-With, Set-Cookie, X-2FA-Code, X-Two-Factor-Code"),
    );
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("Content-Length, Authorization, Set-Cookie"),
    );
    if allow_credentials {
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
            HeaderValue::from_static("true"),
        );
    }
    headers.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from_static("43200"),
    );
}

pub fn split_allowlist(raw: &str) -> Vec<String> {
    raw.split(|c| c == ',' || c == '\n' || c == '\r')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

pub fn normalize_origin(raw: &str) -> Option<(String, String)> {
    let parsed = Url::parse(raw.trim()).ok()?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    let host = parsed.host_str()?.to_ascii_lowercase();
    let host_port = match parsed.port() {
        Some(p) => format!("{host}:{p}"),
        None => host,
    };
    Some((format!("{scheme}://{host_port}"), host_port))
}

pub fn origin_matches_host(origin: &str, host: &str) -> bool {
    let Some((_, origin_host)) = normalize_origin(origin) else {
        return false;
    };
    origin_host.eq_ignore_ascii_case(host.trim())
}

pub fn origin_matches_request(origin: &str, headers: &HeaderMap, peer: Option<SocketAddr>) -> bool {
    let host = requestscheme::request_host(headers);
    if origin_matches_host(origin, &host) {
        return true;
    }
    let Some(addr) = peer else {
        return false;
    };
    if !requestscheme::is_private_proxy(addr.ip()) {
        return false;
    }
    for fh in forwarded_hosts(headers) {
        if origin_matches_host(origin, &fh) {
            return true;
        }
    }
    false
}

/// Rejects opaque (`null`) and cross-site Origins for remote management / MCP admin endpoints.
/// Same-origin GET/HEAD may omit Origin; state-changing methods must present a matching Origin
/// (or trusted reverse-proxy forwarded host, or loopback dev origin when peer is loopback).
pub fn remote_origin_allowed(
    method: &Method,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
) -> bool {
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim();
    if origin.eq_ignore_ascii_case("null") {
        return false;
    }
    if origin.is_empty() {
        return *method == Method::GET || *method == Method::HEAD;
    }
    if origin_matches_request(origin, headers, peer) {
        return true;
    }
    loopback_dev_origin(origin, peer)
}

pub fn request_is_loopback(peer: Option<SocketAddr>) -> bool {
    peer.map(|addr| addr.ip().is_loopback()).unwrap_or(false)
}

fn loopback_dev_origin(origin: &str, peer: Option<SocketAddr>) -> bool {
    if !request_is_loopback(peer) {
        return false;
    }
    let Ok(parsed) = Url::parse(origin) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.trim_matches(|c| c == '[' || c == ']')
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

pub fn match_origin_allowlist(origin: &str, raw_allowlist: &str) -> (bool, bool) {
    let Some((normalized_origin, origin_host)) = normalize_origin(origin) else {
        return (false, false);
    };
    let mut wildcard = false;
    for entry in split_allowlist(raw_allowlist) {
        if entry == "*" {
            wildcard = true;
            continue;
        }
        if entry.contains("://") {
            if let Some((norm_entry, _)) = normalize_origin(&entry) {
                if norm_entry.eq_ignore_ascii_case(&normalized_origin) {
                    return (true, wildcard);
                }
            }
            continue;
        }
        if entry.eq_ignore_ascii_case(&origin_host) {
            return (true, wildcard);
        }
    }
    (false, wildcard)
}

pub fn origin_in_allowlist(origin: &str, raw_allowlist: &str) -> bool {
    let (explicit, wildcard) = match_origin_allowlist(origin, raw_allowlist);
    explicit || wildcard
}

pub fn ws_origin_allowed(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    cfg: &ConfigStore,
) -> bool {
    if !cfg.get_bool_no_write(config::WS_ORIGIN_CHECK_ENABLED_KEY, true) {
        return true;
    }
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim();
    if origin.is_empty() {
        return true;
    }
    if origin_matches_request(origin, headers, peer) {
        return true;
    }
    let allowlist = cfg.get_string_no_write(config::WS_ALLOWED_ORIGINS_KEY, "");
    origin_in_allowlist(origin, &allowlist)
}

pub fn is_api_key_request(headers: &HeaderMap, cfg: &ConfigStore) -> bool {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    is_api_key_valid(auth, cfg)
}

pub fn is_api_key_valid(auth: &str, cfg: &ConfigStore) -> bool {
    let Some(token) = auth.strip_prefix("Bearer ") else {
        return false;
    };
    let expected = cfg.get_string_no_write(config::API_KEY_KEY, "");
    if expected.len() < 12 {
        return false;
    }
    bool::from(token.as_bytes().ct_eq(expected.as_bytes()))
}

pub fn is_authorization_preflight(method: &Method, headers: &HeaderMap) -> bool {
    if *method != Method::OPTIONS {
        return false;
    }
    headers
        .get("access-control-request-headers")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(',')
        .any(|h| h.trim().eq_ignore_ascii_case("authorization"))
}

fn forwarded_hosts(headers: &HeaderMap) -> Vec<String> {
    let mut hosts = Vec::new();
    if let Some(raw) = headers.get("x-forwarded-host").and_then(|v| v.to_str().ok()) {
        for part in raw.split(',') {
            if let Some(h) = clean_forwarded_host(part) {
                hosts.push(h);
            }
        }
    }
    if let Some(raw) = headers.get("forwarded").and_then(|v| v.to_str().ok()) {
        for entry in raw.split(',') {
            for param in entry.split(';') {
                if let Some((k, v)) = param.split_once('=') {
                    if k.trim().eq_ignore_ascii_case("host") {
                        if let Some(h) = clean_forwarded_host(v) {
                            hosts.push(h);
                        }
                    }
                }
            }
        }
    }
    hosts
}

fn clean_forwarded_host(value: &str) -> Option<String> {
    let h = value.trim().trim_matches('"');
    if h.is_empty() || h.contains('/') || h.contains('\\') || h.contains('@') {
        None
    } else {
        Some(h.to_string())
    }
}
