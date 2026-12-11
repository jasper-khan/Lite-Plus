use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{ConnectInfo, Extension, Path as AxumPath, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;

use crate::database::auditlog;
use crate::database::trafficledger::{current_traffic_cycle_for, Usage};
use crate::utils::httpsserver::{normalize_settings, DirectTlsMarker, HttpsManager, HttpsSettings};
use crate::web::auth::{respond_error, respond_success, AuthContext};
use crate::web::state::AppState;

#[derive(Deserialize)]
pub struct TrafficCalibrationReq {
    pub target_up: i64,
    pub target_down: i64,
}

pub async fn get_traffic_calibration(
    State(state): State<Arc<AppState>>,
    AxumPath(uuid): AxumPath<String>,
) -> Response {
    let client = match state.clients.get_client_by_uuid(&uuid) {
        Ok(Some(c)) => c,
        Ok(None) => return respond_error(StatusCode::NOT_FOUND, "服务器不存在"),
        Err(e) => return respond_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("读取服务器失败：{e}")),
    };
    let now = Utc::now();
    if current_traffic_cycle_for(&client, now).is_err() {
        return respond_success(json!({
            "available": false,
            "client": client.uuid,
            "reason": "请先在服务器编辑中设置流量重置日",
        }));
    }
    let snapshot = match state
        .traffic_ledger
        .load_calibration_snapshot(&state.metrics, &client, now)
        .await
    {
        Ok(s) => s,
        Err(e) => {
            return respond_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("读取流量校准信息失败：{e}"),
            );
        }
    };
    if !snapshot.history_complete {
        return respond_success(json!({
            "available": true,
            "history_complete": false,
            "client": client.uuid,
            "reason": "当前周期首日流量已超过指标保留期，无法完整还原。请重新校准当前周期。",
            "snapshot": snapshot,
        }));
    }
    respond_success(json!({
        "available": true,
        "history_complete": true,
        "snapshot": snapshot,
    }))
}

pub async fn update_traffic_calibration(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    AxumPath(uuid): AxumPath<String>,
    axum::Json(req): axum::Json<TrafficCalibrationReq>,
) -> Response {
    if req.target_up < 0 || req.target_down < 0 {
        return respond_error(
            StatusCode::BAD_REQUEST,
            "校准后的上传和下载流量不能小于 0",
        );
    }
    let client = match state.clients.get_client_by_uuid(&uuid) {
        Ok(Some(c)) => c,
        Ok(None) => return respond_error(StatusCode::NOT_FOUND, "服务器不存在"),
        Err(e) => return respond_error(StatusCode::INTERNAL_SERVER_ERROR, &format!("读取服务器失败：{e}")),
    };
    let now = Utc::now();
    let snapshot = match state
        .traffic_ledger
        .calibrate_current_cycle(
            &state.metrics,
            &client,
            Usage {
                up: req.target_up,
                down: req.target_down,
            },
            auth.user_uuid(),
            now,
        )
        .await
    {
        Ok(s) => s,
        Err(e) => {
            return respond_error(StatusCode::BAD_REQUEST, &format!("保存流量校准失败：{e}"));
        }
    };
    let name = if client.name.trim().is_empty() {
        client.uuid.clone()
    } else {
        client.name.trim().to_string()
    };
    auditlog::event_pairs(
        &state.db,
        &auth.remote_ip,
        auth.user_uuid(),
        "warn",
        "audit.traffic_calibrate",
        &[
            ("name", &name),
            ("up", &req.target_up.to_string()),
            ("down", &req.target_down.to_string()),
        ],
    );
    respond_success(json!({
        "available": true,
        "snapshot": snapshot,
    }))
}

pub async fn update_mmdb_geoip(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
) -> Response {
    match state.geoip.update_database().await {
        Ok(()) => {
            auditlog::event_pairs(
                &state.db,
                &auth.remote_ip,
                auth.user_uuid(),
                "info",
                "audit.mmdb_update",
                &[],
            );
            respond_success(json!({ "status": "ok" }))
        }
        Err(e) => respond_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Failed to update GeoIP database: {e}"),
        ),
    }
}

pub async fn get_https_settings(State(state): State<Arc<AppState>>) -> Response {
    let settings = match HttpsManager::load_settings(&state.config) {
        Ok(s) => s,
        Err(e) => {
            return respond_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to load HTTPS settings: {e}"),
            );
        }
    };
    respond_success(json!({
        "settings": settings,
        "status": state.https_mgr.status(),
    }))
}

pub async fn update_https_settings(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    tls_marker: Option<Extension<DirectTlsMarker>>,
    axum::Json(requested): axum::Json<HttpsSettings>,
) -> Response {
    let normalized = match normalize_settings(requested) {
        Ok(n) => n,
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, &e),
    };
    let previous = match HttpsManager::load_settings(&state.config) {
        Ok(p) => p,
        Err(e) => {
            return respond_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to load current HTTPS settings: {e}"),
            );
        }
    };

    let mut disabled_now = false;
    if normalized.https_enabled {
        if let Err(e) = state.https_mgr.apply(normalized.clone()).await {
            return respond_error(StatusCode::BAD_REQUEST, &e);
        }
        if let Err(e) = state.config.set_many(&normalized.config_map()) {
            let _ = state.https_mgr.apply(previous).await;
            return respond_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to save HTTPS settings: {e}"),
            );
        }
    } else {
        if let Err(e) = state.config.set_many(&normalized.config_map()) {
            return respond_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to save HTTPS settings: {e}"),
            );
        }
        if let Err(e) = state
            .https_mgr
            .disable_after_response(normalized.clone(), Duration::from_secs(1))
            .await
        {
            let _ = state.config.set_many(&previous.config_map());
            return respond_error(StatusCode::BAD_REQUEST, &e);
        }
        disabled_now = true;
    }

    state.nodemgt_subhttp.invalidate_cache();
    let _ = state.nodemgt_subhttp.reload().await;
    auditlog::event_pairs(
        &state.db,
        &auth.remote_ip,
        auth.user_uuid(),
        "warn",
        "audit.https_update",
        &[],
    );

    let is_tls = tls_marker.is_some();
    let peer_addr = peer.map(|Extension(c)| c.0);
    let mut resp = respond_success(json!({
        "settings": normalized,
        "status": state.https_mgr.status(),
        "http_origin": state.https_mgr.http_origin(&headers, peer_addr, is_tls),
        "https_origin": state.https_mgr.https_origin(&headers, peer_addr, is_tls),
    }));
    if disabled_now {
        resp.headers_mut().insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=0"),
        );
        resp.headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    resp
}

pub async fn reload_https_certificate(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
) -> Response {
    if let Err(e) = state.https_mgr.reload_certificate().await {
        return respond_error(StatusCode::BAD_REQUEST, &e);
    }
    state.nodemgt_subhttp.invalidate_cache();
    let _ = state.nodemgt_subhttp.reload().await;
    auditlog::event_pairs(
        &state.db,
        &auth.remote_ip,
        auth.user_uuid(),
        "info",
        "audit.https_reload",
        &[],
    );
    respond_success(json!({ "status": state.https_mgr.status() }))
}

pub async fn reuse_root_certificate(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    tls_marker: Option<Extension<DirectTlsMarker>>,
    body: axum::body::Bytes,
) -> Response {
    #[derive(serde::Deserialize, Default)]
    #[serde(default)]
    struct ReuseReq {
        id: String,
    }
    let requested: ReuseReq = serde_json::from_slice(&body).unwrap_or_default();
    let rows = match state.nodemgt_store.list_root_certs() {
        Ok(r) => r,
        Err(e) => return respond_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let issued: Vec<_> = rows
        .into_iter()
        .filter(|r| r.status.eq_ignore_ascii_case(crate::nodemgt::models::CERT_ISSUED))
        .collect();
    if issued.is_empty() {
        return respond_error(StatusCode::BAD_REQUEST, "no issued root certificate");
    }
    let req_id = requested.id.trim();
    let picked = if !req_id.is_empty() {
        match issued.into_iter().find(|r| r.id == req_id) {
            Some(row) => row,
            None => return respond_error(StatusCode::BAD_REQUEST, "root certificate is not issued"),
        }
    } else if issued.len() > 1 {
        let choices: Vec<serde_json::Value> = issued
            .iter()
            .map(|r| {
                json!({
                    "id": r.id,
                    "domain": r.domain,
                    "issuer": r.issuer,
                    "not_after": r.not_after,
                })
            })
            .collect();
        return respond_success(json!({ "need_pick": true, "certs": choices }));
    } else {
        issued.into_iter().next().unwrap()
    };

    let key_pem = match crate::utils::secretcrypt::decrypt(&picked.key_pem) {
        Ok(k) => k,
        Err(e) => return respond_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
    };
    let (cert_path, key_path) = match crate::nodemgt::cert::write_root_files(
        &picked.domain,
        &picked.chain_pem,
        &key_pem,
    ) {
        Ok(p) => p,
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, &e),
    };
    let mut settings = match HttpsManager::load_settings(&state.config) {
        Ok(s) => s,
        Err(e) => {
            return respond_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to load HTTPS settings: {e}"),
            );
        }
    };
    settings.https_certificate_path = cert_path;
    settings.https_private_key_path = key_path;
    let normalized = match normalize_settings(settings) {
        Ok(n) => n,
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, &e),
    };
    let previous = match HttpsManager::load_settings(&state.config) {
        Ok(p) => p,
        Err(e) => return respond_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
    };
    if normalized.https_enabled {
        if let Err(e) = state.https_mgr.apply(normalized.clone()).await {
            return respond_error(StatusCode::BAD_REQUEST, &e);
        }
    }
    if let Err(e) = state.config.set_many(&normalized.config_map()) {
        if normalized.https_enabled {
            let _ = state.https_mgr.apply(previous).await;
        }
        return respond_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Failed to save HTTPS settings: {e}"),
        );
    }
    state.nodemgt_subhttp.invalidate_cache();
    let _ = state.nodemgt_subhttp.reload().await;
    auditlog::event_pairs(
        &state.db,
        &auth.remote_ip,
        auth.user_uuid(),
        "info",
        "audit.https_reuse_root",
        &[("domain", &picked.domain)],
    );
    let is_tls = tls_marker.is_some();
    let peer_addr = peer.map(|Extension(c)| c.0);
    respond_success(json!({
        "settings": normalized,
        "status": state.https_mgr.status(),
        "http_origin": state.https_mgr.http_origin(&headers, peer_addr, is_tls),
        "https_origin": state.https_mgr.https_origin(&headers, peer_addr, is_tls),
        "domain": picked.domain,
    }))
}
