use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::extract::{DefaultBodyLimit, Multipart, State};
use axum::http::{header, Method, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::Router;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map};
use tokio::sync::watch;

use crate::database::accounts::AccountError;
use crate::database::config;
use crate::database::metricstore::{self, MetricStoreConfig};
use crate::web::auth::{respond_error, respond_success, respond_success_message};
use crate::web::state::AppState;
use crate::web::upload::{self, InitReq, UploadIdReq};

pub const PAGE_PATH: &str = "/install";
pub const API_PATH: &str = "/api/install";

#[derive(Debug, Clone, Serialize)]
pub struct InstallStatus {
    pub state: String,
    pub required: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompleteRequest {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    sitename: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    metric_dsn: String,
}

pub struct InstallController {
    app: Arc<AppState>,
    active: AtomicBool,
    state: Mutex<String>,
    done_tx: watch::Sender<bool>,
}

impl InstallController {
    pub fn new(app: Arc<AppState>) -> Arc<Self> {
        let (done_tx, _) = watch::channel(false);
        Arc::new(Self {
            app,
            active: AtomicBool::new(false),
            state: Mutex::new("ready".to_string()),
            done_tx,
        })
    }

    pub fn activate(&self) {
        self.active.store(true, Ordering::SeqCst);
    }

    pub fn deactivate(&self) {
        self.active.store(false, Ordering::SeqCst);
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }

    pub async fn wait_done(&self) {
        let mut rx = self.done_tx.subscribe();
        let _ = rx.wait_for(|&done| done).await;
    }

    pub fn router(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/api/install/status", get(install_status))
            .route("/api/install/complete", post(install_complete))
            .route("/api/install/upload/init", post(install_upload_init))
            .route(
                "/api/install/upload/chunk",
                post(install_upload_chunk).layer(DefaultBodyLimit::max(
                    upload::CHUNK_SIZE as usize + 1024 * 1024,
                )),
            )
            .route("/api/install/upload/merge", post(install_upload_merge))
            .route("/api/install/upload/cancel", post(install_upload_cancel))
            .with_state(Arc::clone(self))
    }
}

async fn install_upload_init(
    State(ctrl): State<Arc<InstallController>>,
    axum::Json(req): axum::Json<InitReq>,
) -> Response {
    if !ctrl.is_active() {
        return StatusCode::NOT_FOUND.into_response();
    }
    upload::handle_upload_init(&ctrl.app, "install", req, true)
}

async fn install_upload_chunk(
    State(ctrl): State<Arc<InstallController>>,
    multipart: Multipart,
) -> Response {
    if !ctrl.is_active() {
        return StatusCode::NOT_FOUND.into_response();
    }
    upload::handle_upload_chunk(Arc::clone(&ctrl.app), "install".to_string(), multipart).await
}

async fn install_upload_merge(
    State(ctrl): State<Arc<InstallController>>,
    axum::Json(req): axum::Json<UploadIdReq>,
) -> Response {
    if !ctrl.is_active() {
        return StatusCode::NOT_FOUND.into_response();
    }
    upload::handle_upload_merge(
        Arc::clone(&ctrl.app),
        "install".to_string(),
        req.upload_id,
        true,
    )
    .await
}

async fn install_upload_cancel(
    State(ctrl): State<Arc<InstallController>>,
    axum::Json(req): axum::Json<UploadIdReq>,
) -> Response {
    if !ctrl.is_active() {
        return StatusCode::NOT_FOUND.into_response();
    }
    upload::handle_upload_cancel(&ctrl.app, "install", &req.upload_id)
}

pub fn completed_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/install/status", get(completed_status))
        .route("/api/install/complete", post(completed_reject))
        .route("/api/install/restore", post(completed_reject))
        .route("/api/install/upload/init", post(completed_reject))
        .route("/api/install/upload/chunk", post(completed_reject))
        .route("/api/install/upload/merge", post(completed_reject))
        .route("/api/install/upload/cancel", post(completed_reject))
}

async fn completed_status() -> Response {
    respond_success(json!(InstallStatus {
        state: "completed".to_string(),
        required: false,
    }))
}

async fn completed_reject() -> Response {
    respond_error(StatusCode::CONFLICT, "installation is already completed")
}

pub async fn first_run_install_redirect(req: Request<Body>, next: Next) -> Response {
    let path = req.uri().path();
    let has_ext = std::path::Path::new(path).extension().is_some();
    if *req.method() == Method::GET && !path.starts_with("/api") && path != PAGE_PATH && !has_ext {
        return Redirect::temporary(PAGE_PATH).into_response();
    }
    let is_api = path.starts_with("/api");
    let mut resp = next.run(req).await;
    if is_api {
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
    }
    resp
}

async fn install_status(State(ctrl): State<Arc<InstallController>>) -> Response {
    if !ctrl.is_active() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let state = ctrl.state.lock().unwrap().clone();
    let required = state != "completed";
    respond_success(json!(InstallStatus { state, required }))
}

async fn install_complete(
    State(ctrl): State<Arc<InstallController>>,
    req: Request<Body>,
) -> Response {
    if !ctrl.is_active() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let bytes = match to_bytes(req.into_body(), 1 << 20).await {
        Ok(b) => b,
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, &format!("invalid request body: {e}")),
    };
    let mut parsed: CompleteRequest = match serde_json::from_slice(&bytes) {
        Ok(r) => r,
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, &format!("invalid request body: {e}")),
    };

    if let Err(msg) = validate_complete_request(&mut parsed) {
        return respond_error(StatusCode::BAD_REQUEST, &msg);
    }

    {
        let mut st = ctrl.state.lock().unwrap();
        if *st != "ready" {
            return respond_error(
                StatusCode::CONFLICT,
                "installation is already completed or running",
            );
        }
        *st = "completing".to_string();
    }

    let (driver, dsn) = match infer_and_test_metric_dsn(&ctrl.app, &parsed.metric_dsn).await {
        Ok(pair) => pair,
        Err(msg) => {
            *ctrl.state.lock().unwrap() = "ready".to_string();
            return respond_error(
                StatusCode::BAD_REQUEST,
                &format!("monitoring database connection failed: {msg}"),
            );
        }
    };

    if let Err(err) = create_account_and_settings(&ctrl.app, &parsed, &driver, &dsn) {
        *ctrl.state.lock().unwrap() = "ready".to_string();
        if err == AccountError::PasswordBusy {
            return respond_error(StatusCode::TOO_MANY_REQUESTS, &err.to_string());
        }
        return respond_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to save installation settings",
        );
    }

    *ctrl.state.lock().unwrap() = "completed".to_string();
    let ctrl_bg = Arc::clone(&ctrl);
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        ctrl_bg.deactivate();
        let _ = ctrl_bg.done_tx.send(true);
    });

    respond_success_message("installation completed", json!({}))
}

fn validate_complete_request(req: &mut CompleteRequest) -> Result<(), String> {
    req.username = req.username.trim().to_string();
    req.sitename = req.sitename.trim().to_string();
    req.description = req.description.trim().to_string();
    req.metric_dsn = req.metric_dsn.trim().to_string();

    let ulen = req.username.chars().count();
    if ulen == 0 || ulen > 64 {
        return Err("username must be between 1 and 64 characters".to_string());
    }
    let plen = req.password.chars().count();
    if !(8..=256).contains(&plen) {
        return Err("password must be between 8 and 256 characters".to_string());
    }
    if !has_strong_password(&req.password) {
        return Err("password must contain uppercase, lowercase letters, and numbers".to_string());
    }
    let slen = req.sitename.chars().count();
    if slen == 0 || slen > 100 {
        return Err("site name must be between 1 and 100 characters".to_string());
    }
    if req.description.chars().count() > 1000 {
        return Err("site description must be at most 1000 characters".to_string());
    }
    if req.metric_dsn.is_empty() {
        return Err("monitoring database DSN is required".to_string());
    }
    Ok(())
}

fn has_strong_password(password: &str) -> bool {
    let mut upper = false;
    let mut lower = false;
    let mut digit = false;
    for ch in password.chars() {
        upper |= ch.is_uppercase();
        lower |= ch.is_lowercase();
        digit |= ch.is_numeric();
    }
    upper && lower && digit
}

async fn infer_and_test_metric_dsn(
    app: &AppState,
    raw_dsn: &str,
) -> Result<(String, String), String> {
    let dsn = raw_dsn.trim();
    if dsn.is_empty() {
        return Err("monitoring database DSN is required".to_string());
    }
    let driver = metricstore::infer_driver_from_dsn(dsn)
        .ok_or_else(|| "cannot infer monitoring database type from DSN".to_string())?;
    let cfg = MetricStoreConfig {
        driver: driver.as_str().to_string(),
        dsn: dsn.to_string(),
        ..MetricStoreConfig::default()
    };
    tokio::time::timeout(Duration::from_secs(15), app.metrics.test_connection(&cfg))
        .await
        .map_err(|_| "monitoring database connection timed out".to_string())??;
    Ok((driver.as_str().to_string(), dsn.to_string()))
}

fn create_account_and_settings(
    app: &AppState,
    req: &CompleteRequest,
    driver: &str,
    dsn: &str,
) -> Result<(), AccountError> {
    let count = app.db.user_count().map_err(AccountError::Internal)?;
    if count != 0 {
        return Err(AccountError::Internal(
            "installation is already completed".to_string(),
        ));
    }
    let user = app.accounts.create_account(&req.username, &req.password)?;
    let mut settings = Map::new();
    settings.insert(config::SITENAME_KEY.to_string(), json!(req.sitename));
    settings.insert(config::DESCRIPTION_KEY.to_string(), json!(req.description));
    settings.insert(config::METRIC_DB_DRIVER_KEY.to_string(), json!(driver));
    settings.insert(config::METRIC_DB_DSN_KEY.to_string(), json!(dsn));
    if let Err(err) = app.config.set_many(&settings) {
        let _ = app.accounts.delete_account_by_username(&user.username);
        return Err(AccountError::Internal(err));
    }
    Ok(())
}
