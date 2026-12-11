use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, HeaderValue, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Router;
use base64::Engine;
use chrono::{DateTime, NaiveDate, NaiveDateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Mutex as AsyncMutex};
use tokio_rustls::rustls::crypto::ring::sign::any_supported_type;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::server::{ClientHello, ResolvesServerCert};
use tokio_rustls::rustls::sign::CertifiedKey;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

use crate::database::config::{self, ConfigStore};
use crate::utils::{log, requestscheme};
use crate::web::state::AppState;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpsSettings {
    #[serde(default)]
    pub https_enabled: bool,
    #[serde(default = "default_https_listen")]
    pub https_listen: String,
    #[serde(default)]
    pub https_redirect_http: bool,
    #[serde(default = "default_cert_path")]
    pub https_certificate_path: String,
    #[serde(default = "default_key_path")]
    pub https_private_key_path: String,
}

fn default_https_listen() -> String {
    ":37888".to_string()
}

fn default_cert_path() -> String {
    "./data/tls/server.crt".to_string()
}

fn default_key_path() -> String {
    "./data/tls/server.key".to_string()
}

impl Default for HttpsSettings {
    fn default() -> Self {
        Self {
            https_enabled: false,
            https_listen: default_https_listen(),
            https_redirect_http: false,
            https_certificate_path: default_cert_path(),
            https_private_key_path: default_key_path(),
        }
    }
}

impl HttpsSettings {
    pub fn config_map(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert(
            config::HTTPS_ENABLED_KEY.to_string(),
            Value::Bool(self.https_enabled),
        );
        m.insert(
            config::HTTPS_LISTEN_KEY.to_string(),
            Value::String(self.https_listen.clone()),
        );
        m.insert(
            config::HTTPS_REDIRECT_HTTP_KEY.to_string(),
            Value::Bool(self.https_redirect_http),
        );
        m.insert(
            config::HTTPS_CERTIFICATE_PATH_KEY.to_string(),
            Value::String(self.https_certificate_path.clone()),
        );
        m.insert(
            config::HTTPS_PRIVATE_KEY_PATH_KEY.to_string(),
            Value::String(self.https_private_key_path.clone()),
        );
        m
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HttpsStatus {
    pub enabled: bool,
    pub running: bool,
    pub ready: bool,
    pub listener_ipv4: bool,
    pub listener_ipv6: bool,
    pub listener_ipv4_available: bool,
    pub listener_ipv6_available: bool,
    pub listener_probe_done: bool,
    pub listen: String,
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub issuer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checked_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_loaded_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Clone, Default)]
pub struct CertMetadata {
    pub domains: Vec<String>,
    pub issuer: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub fingerprint: String,
    pub loaded_at: Option<DateTime<Utc>>,
    pub ready: bool,
}

#[derive(Debug)]
pub struct ManualCertResolver {
    cert_path: String,
    key_path: String,
    state: RwLock<ManualCertState>,
}

#[derive(Debug)]
struct ManualCertState {
    key: Option<Arc<CertifiedKey>>,
    meta: CertMetadata,
    hash: String,
}

impl ManualCertResolver {
    fn new(cert_path: String, key_path: String) -> Result<Arc<Self>, String> {
        let resolver = Arc::new(Self {
            cert_path,
            key_path,
            state: RwLock::new(ManualCertState {
                key: None,
                meta: CertMetadata::default(),
                hash: String::new(),
            }),
        });
        resolver.reload()?;
        Ok(resolver)
    }

    fn reload(&self) -> Result<bool, String> {
        let cert_pem = std::fs::read(&self.cert_path)
            .map_err(|e| format!("read certificate: {e}"))?;
        let key_pem = std::fs::read(&self.key_path)
            .map_err(|e| format!("read private key: {e}"))?;
        let mut hasher = Sha256::new();
        hasher.update(&cert_pem);
        hasher.update(&key_pem);
        let hash = hex::encode(hasher.finalize());

        {
            let g = self.state.read().unwrap();
            if g.hash == hash && g.key.is_some() {
                return Ok(false);
            }
        }

        let (certified, mut meta) = parse_certificate_pair(&cert_pem, &key_pem)?;
        meta.loaded_at = Some(Utc::now());
        meta.ready = true;
        let mut g = self.state.write().unwrap();
        g.key = Some(Arc::new(certified));
        g.meta = meta;
        g.hash = hash;
        Ok(true)
    }

    fn metadata(&self) -> CertMetadata {
        self.state.read().unwrap().meta.clone()
    }
}

impl ResolvesServerCert for ManualCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.state.read().unwrap().key.clone()
    }
}

struct RunningServer {
    id: u64,
    listen_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
}

struct ManagerInner {
    router: Option<Router>,
    http_listen: String,
    settings: HttpsSettings,
    resolver: Option<Arc<ManualCertResolver>>,
    running: Option<RunningServer>,
    watch_stop: Option<watch::Sender<bool>>,
    status: HttpsStatus,
    next_id: u64,
}

pub struct HttpsManager {
    apply_mu: AsyncMutex<()>,
    inner: Mutex<ManagerInner>,
}

impl Default for HttpsManager {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpsManager {
    pub fn new() -> Self {
        Self {
            apply_mu: AsyncMutex::new(()),
            inner: Mutex::new(ManagerInner {
                router: None,
                http_listen: String::new(),
                settings: HttpsSettings::default(),
                resolver: None,
                running: None,
                watch_stop: None,
                status: HttpsStatus::default(),
                next_id: 1,
            }),
        }
    }

    pub fn load_settings(cfg: &ConfigStore) -> Result<HttpsSettings, String> {
        let defaults = HttpsSettings::default();
        let settings = HttpsSettings {
            https_enabled: cfg.get_bool_no_write(config::HTTPS_ENABLED_KEY, defaults.https_enabled),
            https_listen: cfg.get_string_no_write(config::HTTPS_LISTEN_KEY, &defaults.https_listen),
            https_redirect_http: cfg
                .get_bool_no_write(config::HTTPS_REDIRECT_HTTP_KEY, defaults.https_redirect_http),
            https_certificate_path: cfg.get_string_no_write(
                config::HTTPS_CERTIFICATE_PATH_KEY,
                &defaults.https_certificate_path,
            ),
            https_private_key_path: cfg.get_string_no_write(
                config::HTTPS_PRIVATE_KEY_PATH_KEY,
                &defaults.https_private_key_path,
            ),
        };
        normalize_settings(settings)
    }

    pub fn set_router_and_http_listen(&self, router: Router, http_listen: String) {
        let mut g = self.inner.lock().unwrap();
        g.router = Some(router);
        g.http_listen = http_listen.trim().to_string();
    }

    pub async fn start(
        self: &Arc<Self>,
        router: Router,
        settings: HttpsSettings,
        http_listen: String,
    ) -> Result<(), String> {
        self.set_router_and_http_listen(router, http_listen);
        self.apply(settings).await
    }

    pub async fn apply(self: &Arc<Self>, settings: HttpsSettings) -> Result<(), String> {
        let _guard = self.apply_mu.lock().await;
        let normalized = match normalize_settings(settings.clone()) {
            Ok(n) => n,
            Err(e) => {
                self.set_error(settings, &e);
                return Err(e);
            }
        };

        let resolver_res = build_resolver(&normalized);
        if normalized.https_enabled {
            if let Err(ref e) = resolver_res {
                self.set_error(normalized, e);
                return Err(e.clone());
            }
        }
        let (resolver, err_text) = match resolver_res {
            Ok(r) => (r, String::new()),
            Err(e) => (None, e),
        };

        let (router, old_running, old_listen) = {
            let g = self.inner.lock().unwrap();
            let Some(router) = g.router.clone() else {
                return Err("HTTPS server is not initialized".to_string());
            };
            (
                router,
                g.running.as_ref().map(|r| (r.id, r.shutdown_tx.clone(), r.listen_addr)),
                g.settings.https_listen.clone(),
            )
        };

        if !normalized.https_enabled {
            let old_tx = {
                let mut g = self.inner.lock().unwrap();
                stop_watcher_locked(&mut g);
                g.settings = normalized.clone();
                g.resolver = resolver.clone();
                let old = g.running.take();
                g.status = status_from(&normalized, resolver.as_deref(), false, &err_text);
                old.map(|r| r.shutdown_tx)
            };
            if let Some(tx) = old_tx {
                let _ = tx.send(true);
            }
            return Ok(());
        }

        let Some(active_resolver) = resolver else {
            let err = "certificate and private key paths are required".to_string();
            self.set_error(normalized, &err);
            return Err(err);
        };

        if let Some((_, _, _)) = old_running {
            if old_listen == normalized.https_listen {
                let mut g = self.inner.lock().unwrap();
                stop_watcher_locked(&mut g);
                g.settings = normalized.clone();
                g.resolver = Some(Arc::clone(&active_resolver));
                g.status = status_from(&normalized, Some(&active_resolver), true, "");
                self.start_watcher_locked(&mut g, Arc::clone(&active_resolver));
                return Ok(());
            }
        }

        let (listeners, local_addr) = bind_https_listeners(&normalized.https_listen)
            .await
            .map_err(|e| {
                let msg = format!("listen on {}: {e}", normalized.https_listen);
                self.set_error(normalized.clone(), &msg);
                msg
            })?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_id = {
            let mut g = self.inner.lock().unwrap();
            let id = g.next_id;
            g.next_id += 1;
            stop_watcher_locked(&mut g);
            let old = g.running.replace(RunningServer {
                id,
                listen_addr: local_addr,
                shutdown_tx: shutdown_tx.clone(),
            });
            g.settings = normalized.clone();
            g.resolver = Some(Arc::clone(&active_resolver));
            g.status = status_from(&normalized, Some(&active_resolver), true, "");
            g.status.listener_probe_done = false;
            self.start_watcher_locked(&mut g, Arc::clone(&active_resolver));
            if let Some(prev) = old {
                let _ = prev.shutdown_tx.send(true);
            }
            id
        };

        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            run_https_mux_server(mgr, server_id, listeners, local_addr, router, shutdown_rx).await;
        });

        let mgr_probe = Arc::clone(self);
        let probe_settings = normalized.clone();
        let active_port = local_addr.port();
        tokio::spawn(async move {
            probe_listener_families(mgr_probe, server_id, probe_settings, active_port).await;
        });

        log::info(
            "https",
            &format!("Built-in HTTPS server is listening on {}", normalized.https_listen),
        );
        Ok(())
    }

    pub async fn disable_after_response(
        self: &Arc<Self>,
        settings: HttpsSettings,
        delay: Duration,
    ) -> Result<(), String> {
        let normalized = normalize_settings(settings)?;
        if normalized.https_enabled {
            return Err("deferred HTTPS shutdown requires HTTPS to be disabled".to_string());
        }
        let (resolver, err_text) = match build_resolver(&normalized) {
            Ok(r) => (r, String::new()),
            Err(e) => (None, e),
        };
        let (server_id, shutdown_tx) = {
            let _guard = self.apply_mu.lock().await;
            let mut g = self.inner.lock().unwrap();
            if g.router.is_none() {
                return Err("HTTPS server is not initialized".to_string());
            }
            stop_watcher_locked(&mut g);
            let running = g.running.is_some();
            let prev = g.status.clone();
            g.settings = normalized.clone();
            g.resolver = resolver.clone();
            g.status = status_from(&normalized, resolver.as_deref(), running, &err_text);
            if running {
                g.status.listener_ipv4 = prev.listener_ipv4;
                g.status.listener_ipv6 = prev.listener_ipv6;
                g.status.listener_probe_done = prev.listener_probe_done;
            }
            match g.running {
                Some(ref r) => (Some(r.id), Some(r.shutdown_tx.clone())),
                None => (None, None),
            }
        };

        if let (Some(id), Some(tx)) = (server_id, shutdown_tx) {
            let mgr = Arc::clone(self);
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _guard = mgr.apply_mu.lock().await;
                let should_stop = {
                    let g = mgr.inner.lock().unwrap();
                    !g.settings.https_enabled
                        && g.running.as_ref().map(|r| r.id) == Some(id)
                };
                if !should_stop {
                    return;
                }
                let _ = tx.send(true);
                let mut g = mgr.inner.lock().unwrap();
                if g.running.as_ref().map(|r| r.id) == Some(id) && !g.settings.https_enabled {
                    g.running = None;
                    g.status = status_from(&g.settings, g.resolver.as_deref(), false, &err_text);
                }
            });
        }
        Ok(())
    }

    pub async fn reload_certificate(&self) -> Result<(), String> {
        let resolver = self
            .inner
            .lock()
            .unwrap()
            .resolver
            .clone()
            .ok_or_else(|| "certificate paths are not configured".to_string())?;
        let mut last_err = None;
        for attempt in 0..3 {
            let r = Arc::clone(&resolver);
            let res = tokio::task::spawn_blocking(move || r.reload())
                .await
                .map_err(|e| e.to_string())
                .and_then(|inner| inner);
            match res {
                Ok(_) => {
                    last_err = None;
                    break;
                }
                Err(e) => {
                    last_err = Some(e);
                    if attempt < 2 {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            }
        }
        let err_text = last_err.clone().unwrap_or_default();
        self.refresh_status(&resolver, &err_text);
        if let Some(e) = last_err {
            return Err(e);
        }
        Ok(())
    }

    pub fn status(&self) -> HttpsStatus {
        self.inner.lock().unwrap().status.clone()
    }

    pub fn current_resolver(&self) -> Option<Arc<ManualCertResolver>> {
        self.inner.lock().unwrap().resolver.clone()
    }

    pub fn strict_https_enabled(&self) -> bool {
        let g = self.inner.lock().unwrap();
        g.settings.https_enabled && g.settings.https_redirect_http
    }

    pub fn should_redirect(&self, headers: &HeaderMap, peer: Option<SocketAddr>, is_tls: bool) -> bool {
        if is_tls || requestscheme::is_https(headers, peer, is_tls) {
            return false;
        }
        let g = self.inner.lock().unwrap();
        g.settings.https_enabled
            && g.settings.https_redirect_http
            && g.status.running
            && g.status.ready
    }

    pub fn redirect_url(&self, headers: &HeaderMap, path_and_query: &str) -> Result<String, String> {
        let (listen, active_port) = {
            let g = self.inner.lock().unwrap();
            (
                g.settings.https_listen.clone(),
                g.running.as_ref().map(|r| r.listen_addr.port()),
            )
        };
        let (_, mut https_port) = split_host_port(&listen)?;
        if https_port == "0" {
            if let Some(p) = active_port {
                https_port = p.to_string();
            }
        }
        let raw_host = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .trim();
        if raw_host.is_empty() {
            return Err("missing Host header".to_string());
        }
        let (host_only, had_port) = match split_host_port(raw_host) {
            Ok((h, _)) => (h, true),
            Err(_) => (raw_host.trim_matches(&['[', ']'][..]).to_string(), false),
        };
        let host = if had_port && https_port != "443" {
            join_host_port(&host_only, &https_port)
        } else if host_only.contains(':') {
            format!("[{}]", host_only.trim_matches(&['[', ']'][..]))
        } else {
            host_only
        };
        let pq = if path_and_query.starts_with('/') {
            path_and_query.to_string()
        } else {
            format!("/{path_and_query}")
        };
        Ok(format!("https://{host}{pq}"))
    }

    pub fn http_origin(&self, headers: &HeaderMap, peer: Option<SocketAddr>, is_tls: bool) -> String {
        if !is_tls || requestscheme::is_forwarded_https(headers, peer) {
            return String::new();
        }
        let http_listen = self.inner.lock().unwrap().http_listen.clone();
        let Ok((listen_host, port)) = split_host_port(&http_listen) else {
            return String::new();
        };
        if port.is_empty() || port == "0" {
            return String::new();
        }
        let raw_host = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .trim();
        let mut host = match split_host_port(raw_host) {
            Ok((h, _)) => h,
            Err(_) => raw_host.trim_matches(&['[', ']'][..]).to_string(),
        };
        if host.is_empty() {
            host = listen_host.trim_matches(&['[', ']'][..]).to_string();
        }
        if host.is_empty() || host.parse::<IpAddr>().map(|ip| ip.is_unspecified()).unwrap_or(false) {
            return String::new();
        }
        let formatted = if port != "80" {
            join_host_port(&host, &port)
        } else if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        };
        format!("http://{formatted}")
    }

    pub fn https_origin(&self, headers: &HeaderMap, peer: Option<SocketAddr>, is_tls: bool) -> String {
        if is_tls || requestscheme::is_https(headers, peer, is_tls) {
            return String::new();
        }
        let Ok(target) = self.redirect_url(headers, "/") else {
            return String::new();
        };
        match url::Url::parse(&target) {
            Ok(u) if u.scheme() == "https" => {
                let host = u.host_str().unwrap_or("");
                if host.is_empty() {
                    String::new()
                } else if let Some(port) = u.port() {
                    format!("https://{host}:{port}")
                } else {
                    format!("https://{host}")
                }
            }
            _ => String::new(),
        }
    }

    pub fn shutdown(&self) {
        let mut g = self.inner.lock().unwrap();
        stop_watcher_locked(&mut g);
        if let Some(r) = g.running.take() {
            let _ = r.shutdown_tx.send(true);
        }
        g.status.running = false;
        g.status.ready = false;
        g.status.listener_ipv4 = false;
        g.status.listener_ipv6 = false;
        g.status.listener_probe_done = true;
    }

    fn set_error(&self, settings: HttpsSettings, err: &str) {
        let mut g = self.inner.lock().unwrap();
        let running = g.running.is_some();
        g.settings = settings.clone();
        g.status = status_from(&settings, g.resolver.as_deref(), running, err);
    }

    fn refresh_status(&self, resolver: &ManualCertResolver, err_text: &str) {
        let meta = resolver.metadata();
        let mut g = self.inner.lock().unwrap();
        g.status.domains = meta.domains;
        g.status.issuer = meta.issuer;
        g.status.expires_at = meta.expires_at;
        g.status.fingerprint = meta.fingerprint;
        g.status.last_loaded_at = meta.loaded_at;
        g.status.last_checked_at = Some(Utc::now());
        g.status.ready = meta.ready;
        g.status.error = err_text.to_string();
    }

    fn start_watcher_locked(
        self: &Arc<Self>,
        g: &mut ManagerInner,
        resolver: Arc<ManualCertResolver>,
    ) {
        let (tx, mut rx) = watch::channel(false);
        g.watch_stop = Some(tx);
        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(30));
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = rx.changed() => {
                        if *rx.borrow() {
                            return;
                        }
                    }
                    _ = ticker.tick() => {
                        match resolver.reload() {
                            Ok(changed) => {
                                mgr.refresh_status(&resolver, "");
                                if changed {
                                    log::info("https", "TLS certificate was reloaded without restarting Plus");
                                }
                            }
                            Err(e) => {
                                mgr.refresh_status(&resolver, &e);
                                log::error("https", &format!("TLS certificate reload failed: {e}"));
                            }
                        }
                    }
                }
            }
        });
    }
}

fn stop_watcher_locked(g: &mut ManagerInner) {
    if let Some(tx) = g.watch_stop.take() {
        let _ = tx.send(true);
    }
}

fn build_resolver(settings: &HttpsSettings) -> Result<Option<Arc<ManualCertResolver>>, String> {
    if !settings.https_enabled {
        let cert_ok = !settings.https_certificate_path.trim().is_empty()
            && Path::new(settings.https_certificate_path.trim()).exists();
        let key_ok = !settings.https_private_key_path.trim().is_empty()
            && Path::new(settings.https_private_key_path.trim()).exists();
        if !cert_ok || !key_ok {
            return Ok(None);
        }
    }
    let r = ManualCertResolver::new(
        settings.https_certificate_path.clone(),
        settings.https_private_key_path.clone(),
    )?;
    Ok(Some(r))
}

fn protocol_stack_available(addr: &str) -> bool {
    std::net::TcpListener::bind(addr).is_ok()
}

fn status_from(
    settings: &HttpsSettings,
    resolver: Option<&ManualCertResolver>,
    running: bool,
    err_text: &str,
) -> HttpsStatus {
    let ipv4_avail = protocol_stack_available("127.0.0.1:0");
    let ipv6_avail = protocol_stack_available("[::1]:0");
    let mut status = HttpsStatus {
        enabled: settings.https_enabled,
        running,
        ready: false,
        listener_ipv4: false,
        listener_ipv6: false,
        listener_ipv4_available: ipv4_avail,
        listener_ipv6_available: ipv6_avail,
        listener_probe_done: !running,
        listen: settings.https_listen.clone(),
        domains: Vec::new(),
        issuer: String::new(),
        expires_at: None,
        last_checked_at: Some(Utc::now()),
        last_loaded_at: None,
        fingerprint: String::new(),
        error: err_text.to_string(),
    };
    if let Some(r) = resolver {
        let meta = r.metadata();
        status.domains = meta.domains;
        status.issuer = meta.issuer;
        status.expires_at = meta.expires_at;
        status.last_loaded_at = meta.loaded_at;
        status.fingerprint = meta.fingerprint;
        status.ready = meta.ready;
    }
    status
}

pub fn normalize_settings(mut settings: HttpsSettings) -> Result<HttpsSettings, String> {
    settings.https_listen = settings.https_listen.trim().to_string();
    if settings.https_listen.is_empty() {
        settings.https_listen = default_https_listen();
    }
    if !settings.https_listen.contains(':') {
        settings.https_listen = format!(":{}", settings.https_listen);
    }
    let (host, port) = split_host_port(&settings.https_listen)
        .map_err(|e| format!("invalid HTTPS listen address: {e}"))?;
    let _port_num: u16 = port
        .parse()
        .map_err(|_| format!("invalid HTTPS listen port: {port}"))?;
    settings.https_listen = join_host_port(&host, &port);

    settings.https_certificate_path = settings.https_certificate_path.trim().to_string();
    settings.https_private_key_path = settings.https_private_key_path.trim().to_string();
    if settings.https_enabled
        && (settings.https_certificate_path.is_empty()
            || settings.https_private_key_path.is_empty())
    {
        return Err("certificate and private key paths are required".to_string());
    }
    Ok(settings)
}

fn split_host_port(addr: &str) -> Result<(String, String), String> {
    if let Some(rest) = addr.strip_prefix('[') {
        let Some((host, port_part)) = rest.split_once("]:") else {
            return Err("missing closing bracket or port".to_string());
        };
        return Ok((host.to_string(), port_part.to_string()));
    }
    let Some((host, port)) = addr.rsplit_once(':') else {
        return Err("missing port".to_string());
    };
    if host.contains(':') {
        return Err("IPv6 address must be bracketed".to_string());
    }
    Ok((host.to_string(), port.to_string()))
}

fn join_host_port(host: &str, port: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub(crate) async fn bind_https_listeners(listen: &str) -> Result<(Vec<TcpListener>, SocketAddr), String> {
    if let Some(port) = listen.strip_prefix(':') {
        // Wildcard ":port": prefer dual-stack / paired IPv6 + IPv4 listeners.
        let mut listeners = Vec::new();
        match TcpListener::bind(format!("[::]:{port}")).await {
            Ok(v6) => {
                let v6_addr = v6.local_addr().map_err(|e| e.to_string())?;
                let active_port = v6_addr.port();
                listeners.push(v6);
                // If the OS defaulted [::] to IPV6_V6ONLY=1 (e.g. Windows or bindv6only=1),
                // also bind 0.0.0.0 on the exact same port. If Linux already serves dual-stack
                // on [::], 0.0.0.0 returns AddrInUse and [::] handles both families.
                match TcpListener::bind(format!("0.0.0.0:{active_port}")).await {
                    Ok(v4) => listeners.push(v4),
                    Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {}
                    Err(_) => {}
                }
                return Ok((listeners, v6_addr));
            }
            Err(_) => {
                let v4 = TcpListener::bind(format!("0.0.0.0:{port}"))
                    .await
                    .map_err(|e| e.to_string())?;
                let v4_addr = v4.local_addr().map_err(|e| e.to_string())?;
                listeners.push(v4);
                return Ok((listeners, v4_addr));
            }
        }
    }
    let l = TcpListener::bind(listen).await.map_err(|e| e.to_string())?;
    let addr = l.local_addr().map_err(|e| e.to_string())?;
    Ok((vec![l], addr))
}

async fn probe_tcp_addr(addr: &str) -> bool {
    tokio::time::timeout(Duration::from_secs(2), tokio::net::TcpStream::connect(addr))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
}

async fn probe_listener_families(
    mgr: Arc<HttpsManager>,
    server_id: u64,
    settings: HttpsSettings,
    active_port: u16,
) {
    let (host, _) = match split_host_port(&settings.https_listen) {
        Ok(pair) => pair,
        Err(_) => return,
    };
    let trimmed_host = host.trim_matches(&['[', ']'][..]);
    let (ipv4, ipv6) = if trimmed_host.is_empty() {
        let v4 = probe_tcp_addr(&format!("127.0.0.1:{active_port}")).await;
        let v6 = probe_tcp_addr(&format!("[::1]:{active_port}")).await;
        (v4, v6)
    } else if let Ok(ip) = trimmed_host.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(v4_ip) => {
                let target = if v4_ip.is_unspecified() {
                    "127.0.0.1".to_string()
                } else {
                    v4_ip.to_string()
                };
                (probe_tcp_addr(&format!("{target}:{active_port}")).await, false)
            }
            std::net::IpAddr::V6(v6_ip) => {
                let target = if v6_ip.is_unspecified() {
                    "::1".to_string()
                } else {
                    v6_ip.to_string()
                };
                (false, probe_tcp_addr(&format!("[{target}]:{active_port}")).await)
            }
        }
    } else {
        let v4 = probe_tcp_addr(&format!("{trimmed_host}:{active_port}")).await;
        (v4, false)
    };

    let mut g = mgr.inner.lock().unwrap();
    if g.running.as_ref().map(|r| r.id) == Some(server_id) {
        g.status.listener_ipv4 = ipv4;
        g.status.listener_ipv6 = ipv6;
        g.status.listener_probe_done = true;
    }
}

// ---- Middleware for HTTP -> HTTPS redirect & security headers ----

#[derive(Debug, Clone, Copy)]
pub struct DirectTlsMarker;

pub async fn https_redirect_middleware(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let is_tls = req.extensions().get::<DirectTlsMarker>().is_some();
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let secure = is_tls || requestscheme::is_https(req.headers(), peer, is_tls);

    if state.https_mgr.should_redirect(req.headers(), peer, is_tls) {
        let pq = req
            .uri()
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/");
        if let Ok(location) = state.https_mgr.redirect_url(req.headers(), pq) {
            let mut resp = Response::builder()
                .status(StatusCode::TEMPORARY_REDIRECT)
                .header(header::LOCATION, location)
                .header(
                    header::CACHE_CONTROL,
                    "no-store, no-cache, must-revalidate, max-age=0",
                )
                .header(header::PRAGMA, "no-cache")
                .header(header::EXPIRES, "0")
                .body(Body::empty())
                .unwrap_or_else(|_| StatusCode::TEMPORARY_REDIRECT.into_response());
            apply_security_headers(&state.https_mgr, resp.headers_mut(), secure);
            return resp;
        }
    }

    let mut resp = next.run(req).await;
    apply_security_headers(&state.https_mgr, resp.headers_mut(), secure);
    resp
}

fn apply_security_headers(mgr: &HttpsManager, headers: &mut HeaderMap, secure: bool) {
    if secure {
        let hsts = if mgr.strict_https_enabled() {
            "max-age=31536000"
        } else {
            "max-age=0"
        };
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static(hsts),
        );
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
}

// ---- Same-port HTTP + TLS Mux Server using axum::serve::Listener ----

struct PrefixedStream {
    prefix: Option<u8>,
    inner: TcpStream,
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(b) = self.prefix.take() {
            if buf.remaining() > 0 {
                buf.put_slice(&[b]);
                return Poll::Ready(Ok(()));
            }
            self.prefix = Some(b);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct ChannelListener<S> {
    addr: SocketAddr,
    rx: mpsc::Receiver<(S, SocketAddr)>,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> axum::serve::Listener
    for ChannelListener<S>
{
    type Io = S;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(pair) => pair,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.addr)
    }
}

struct DynamicResolverWrapper {
    mgr: Arc<HttpsManager>,
}

impl std::fmt::Debug for DynamicResolverWrapper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DynamicResolverWrapper")
    }
}

impl ResolvesServerCert for DynamicResolverWrapper {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let resolver = self.mgr.current_resolver()?;
        resolver.resolve(client_hello)
    }
}

#[derive(Debug, Clone, Copy)]
struct MuxPeerAddr(SocketAddr);

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>
    axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, ChannelListener<S>>>
    for MuxPeerAddr
{
    fn connect_info(stream: axum::serve::IncomingStream<'_, ChannelListener<S>>) -> Self {
        Self(*stream.remote_addr())
    }
}

async fn bridge_mux_connect_info(mut req: Request<Body>, next: Next) -> Response {
    if let Some(ConnectInfo(MuxPeerAddr(addr))) = req
        .extensions()
        .get::<ConnectInfo<MuxPeerAddr>>()
        .copied()
    {
        req.extensions_mut().insert(ConnectInfo(addr));
    }
    next.run(req).await
}

async fn run_https_mux_server(
    mgr: Arc<HttpsManager>,
    server_id: u64,
    tcp_listeners: Vec<TcpListener>,
    local_addr: SocketAddr,
    app_router: Router,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    let resolver = Arc::new(DynamicResolverWrapper {
        mgr: Arc::clone(&mgr),
    });
    let mut tls_cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let (tls_tx, tls_rx) = mpsc::channel::<(tokio_rustls::server::TlsStream<PrefixedStream>, SocketAddr)>(64);
    let (http_tx, http_rx) = mpsc::channel::<(PrefixedStream, SocketAddr)>(64);

    // TLS router marks each request with DirectTlsMarker
    let tls_router = app_router.layer(axum::middleware::from_fn(
        |mut req: Request<Body>, next: Next| async move {
            req.extensions_mut().insert(DirectTlsMarker);
            next.run(req).await
        },
    ));

    // Plain HTTP on the HTTPS port either redirects or returns 400
    let mgr_http = Arc::clone(&mgr);
    let http_redirect_router = Router::new().fallback(move |req: Request<Body>| {
        let mgr = Arc::clone(&mgr_http);
        async move {
            let peer = req
                .extensions()
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ci| ci.0);
            let mut resp = if !mgr.should_redirect(req.headers(), peer, false) {
                (
                    StatusCode::BAD_REQUEST,
                    "Client sent an HTTP request to an HTTPS server.",
                )
                    .into_response()
            } else {
                let pq = req
                    .uri()
                    .path_and_query()
                    .map(|p| p.as_str())
                    .unwrap_or("/");
                match mgr.redirect_url(req.headers(), pq) {
                    Ok(loc) => Response::builder()
                        .status(StatusCode::TEMPORARY_REDIRECT)
                        .header(header::LOCATION, loc)
                        .header(
                            header::CACHE_CONTROL,
                            "no-store, no-cache, must-revalidate, max-age=0",
                        )
                        .header(header::PRAGMA, "no-cache")
                        .header(header::EXPIRES, "0")
                        .body(Body::empty())
                        .unwrap_or_else(|_| StatusCode::TEMPORARY_REDIRECT.into_response()),
                    Err(_) => (StatusCode::BAD_REQUEST, "Invalid HTTPS redirect target.")
                        .into_response(),
                }
            };
            apply_security_headers(&mgr, resp.headers_mut(), false);
            resp
        }
    });

    let tls_router = tls_router.layer(axum::middleware::from_fn(bridge_mux_connect_info));
    let http_redirect_router =
        http_redirect_router.layer(axum::middleware::from_fn(bridge_mux_connect_info));

    let mut tls_shutdown = shutdown_rx.clone();
    let tls_listener = ChannelListener {
        addr: local_addr,
        rx: tls_rx,
    };
    let tls_task = tokio::spawn(async move {
        let _ = axum::serve(
            tls_listener,
            tls_router.into_make_service_with_connect_info::<MuxPeerAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = tls_shutdown.wait_for(|&v| v).await;
        })
        .await;
    });

    let mut http_shutdown = shutdown_rx.clone();
    let http_listener = ChannelListener {
        addr: local_addr,
        rx: http_rx,
    };
    let http_task = tokio::spawn(async move {
        let _ = axum::serve(
            http_listener,
            http_redirect_router.into_make_service_with_connect_info::<MuxPeerAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = http_shutdown.wait_for(|&v| v).await;
        })
        .await;
    });

    let mut accept_tasks = Vec::with_capacity(tcp_listeners.len());
    for listener in tcp_listeners {
        let mut l_shutdown = shutdown_rx.clone();
        let acceptor = acceptor.clone();
        let tls_tx = tls_tx.clone();
        let http_tx = http_tx.clone();
        accept_tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = l_shutdown.changed() => {
                        if *l_shutdown.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let (mut stream, peer) = match accepted {
                            Ok(pair) => pair,
                            Err(e) => {
                                // Never kill the HTTPS listener on transient accept errors (EMFILE/ECONNABORTED).
                                log::error("https", &format!("HTTPS accept error (retrying): {e}"));
                                tokio::time::sleep(Duration::from_millis(50)).await;
                                continue;
                            }
                        };
                        let acceptor = acceptor.clone();
                        let tls_tx = tls_tx.clone();
                        let http_tx = http_tx.clone();
                        tokio::spawn(async move {
                            let mut first = [0u8; 1];
                            match tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut first)).await {
                                Ok(Ok(_)) => {
                                    let prefixed = PrefixedStream {
                                        prefix: Some(first[0]),
                                        inner: stream,
                                    };
                                    if first[0] == 0x16 {
                                        if let Ok(Ok(tls_stream)) = tokio::time::timeout(
                                            Duration::from_secs(10),
                                            acceptor.accept(prefixed),
                                        ).await {
                                            let _ = tls_tx.send((tls_stream, peer)).await;
                                        }
                                    } else {
                                        let _ = http_tx.send((prefixed, peer)).await;
                                    }
                                }
                                _ => {}
                            }
                        });
                    }
                }
            }
        }));
    }

    let _ = shutdown_rx.wait_for(|&v| v).await;
    for t in accept_tasks {
        let _ = t.await;
    }

    drop(tls_tx);
    drop(http_tx);
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        let _ = tls_task.await;
        let _ = http_task.await;
    })
    .await;

    let mut g = mgr.inner.lock().unwrap();
    if g.running.as_ref().map(|r| r.id) == Some(server_id) {
        g.running = None;
        g.status.running = false;
    }
}

// ---- Minimal PEM & X.509 DER Parser (Zero Extra Crates) ----

pub fn load_certified_key_files(cert_path: &str, key_path: &str) -> Result<CertifiedKey, String> {
    let cert_pem = std::fs::read(cert_path).map_err(|e| format!("read certificate: {e}"))?;
    let key_pem = std::fs::read(key_path).map_err(|e| format!("read private key: {e}"))?;
    let certs = parse_pem_certs(&cert_pem)?;
    let key = parse_pem_private_key(&key_pem)?;
    let signing_key =
        any_supported_type(&key).map_err(|e| format!("unsupported private key: {e}"))?;
    let certified = CertifiedKey::new(certs, signing_key);
    certified
        .keys_match()
        .map_err(|_| "certificate and private key do not match".to_string())?;
    Ok(certified)
}

pub fn certificate_domains(cert_path: &str) -> Result<Vec<String>, String> {
    let cert_pem = std::fs::read(cert_path).map_err(|e| format!("read certificate: {e}"))?;
    let certs = parse_pem_certs(&cert_pem)?;
    let meta = parse_x509_leaf_metadata(certs[0].as_ref())?;
    Ok(meta.domains)
}

pub fn parse_certificate_pair(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<(CertifiedKey, CertMetadata), String> {
    let certs = parse_pem_certs(cert_pem)?;
    if certs.is_empty() {
        return Err("certificate chain is empty".to_string());
    }
    let key = parse_pem_private_key(key_pem)?;
    let signing_key = any_supported_type(&key)
        .map_err(|e| format!("unsupported private key: {e}"))?;

    let leaf_der = certs[0].as_ref();
    let meta = parse_x509_leaf_metadata(leaf_der)?;
    if let Some(exp) = meta.expires_at {
        if Utc::now() > exp {
            return Err("certificate has expired".to_string());
        }
    }

    let certified = CertifiedKey::new(certs, signing_key);
    certified
        .keys_match()
        .map_err(|_| "certificate and private key do not match".to_string())?;
    Ok((certified, meta))
}

fn parse_pem_blocks(input: &[u8]) -> Vec<(String, Vec<u8>)> {
    let text = String::from_utf8_lossy(input);
    let mut blocks = Vec::new();
    let mut current_label: Option<String> = None;
    let mut b64 = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("-----BEGIN ") {
            if let Some(label) = rest.strip_suffix("-----") {
                current_label = Some(label.trim().to_string());
                b64.clear();
                continue;
            }
        }
        if let Some(rest) = trimmed.strip_prefix("-----END ") {
            if rest.ends_with("-----") {
                if let Some(label) = current_label.take() {
                    if let Ok(decoded) =
                        base64::engine::general_purpose::STANDARD.decode(b64.as_bytes())
                    {
                        blocks.push((label, decoded));
                    }
                }
                b64.clear();
                continue;
            }
        }
        if current_label.is_some() {
            b64.push_str(trimmed);
        }
    }
    blocks
}

fn parse_pem_certs(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, String> {
    let certs: Vec<CertificateDer<'static>> = parse_pem_blocks(pem)
        .into_iter()
        .filter(|(label, _)| label == "CERTIFICATE")
        .map(|(_, der)| CertificateDer::from(der))
        .collect();
    if certs.is_empty() {
        return Err("certificate chain is empty".to_string());
    }
    Ok(certs)
}

fn parse_pem_private_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>, String> {
    for (label, der) in parse_pem_blocks(pem) {
        match label.as_str() {
            "PRIVATE KEY" => return Ok(PrivateKeyDer::Pkcs8(der.into())),
            "RSA PRIVATE KEY" => return Ok(PrivateKeyDer::Pkcs1(der.into())),
            "EC PRIVATE KEY" => return Ok(PrivateKeyDer::Sec1(der.into())),
            _ => {}
        }
    }
    Err("no supported private key found in PEM".to_string())
}

fn parse_x509_leaf_metadata(der: &[u8]) -> Result<CertMetadata, String> {
    let sum = Sha256::digest(der);
    let fingerprint = hex::encode(sum);

    let (cert_seq, _) = read_tlv(der, 0x30)?;
    let (tbs, _) = read_tlv(cert_seq, 0x30)?;
    let mut cursor = tbs;

    // Optional [0] version
    if cursor.first() == Some(&0xA0) {
        let (_, rest) = read_tlv_any(cursor)?;
        cursor = rest;
    }
    // serialNumber
    let (_, rest) = read_tlv_any(cursor)?;
    cursor = rest;
    // signature algorithm
    let (_, rest) = read_tlv_any(cursor)?;
    cursor = rest;
    // issuer Name
    let (issuer_val, rest) = read_tlv(cursor, 0x30)?;
    let issuer = extract_common_name(issuer_val).unwrap_or_default();
    cursor = rest;
    // validity SEQUENCE { notBefore, notAfter }
    let (validity_val, rest) = read_tlv(cursor, 0x30)?;
    let (_, not_after_tlv) = read_tlv_any(validity_val)?;
    let (tag, not_after_bytes, _) = read_tlv_raw(not_after_tlv)?;
    let expires_at = parse_asn1_time(tag, not_after_bytes);
    cursor = rest;
    // subject Name
    let (subject_val, rest) = read_tlv(cursor, 0x30)?;
    let subject_cn = extract_common_name(subject_val);
    cursor = rest;
    // subjectPublicKeyInfo
    let (_, mut rest) = read_tlv_any(cursor)?;

    let mut domains = BTreeSet::new();
    if let Some(cn) = subject_cn {
        if !cn.trim().is_empty() {
            domains.insert(cn.trim().to_string());
        }
    }

    // Walk remaining optional fields to find [3] extensions
    while !rest.is_empty() {
        let (tag, val, next) = read_tlv_raw(rest)?;
        rest = next;
        if tag == 0xA3 {
            if let Ok((ext_seq, _)) = read_tlv(val, 0x30) {
                extract_san_dns_names(ext_seq, &mut domains);
            }
        }
    }

    Ok(CertMetadata {
        domains: domains.into_iter().collect(),
        issuer,
        expires_at,
        fingerprint,
        loaded_at: None,
        ready: false,
    })
}

fn read_tlv_raw(input: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    if input.len() < 2 {
        return Err("truncated ASN.1 DER".to_string());
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let num_bytes = (len_byte & 0x7F) as usize;
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return Err("invalid ASN.1 length".to_string());
        }
        let mut l = 0usize;
        for &b in &input[2..2 + num_bytes] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + num_bytes)
    };
    if input.len() < header_len + len {
        return Err("truncated ASN.1 value".to_string());
    }
    Ok((tag, &input[header_len..header_len + len], &input[header_len + len..]))
}

fn read_tlv_any(input: &[u8]) -> Result<(&[u8], &[u8]), String> {
    let (_, val, rest) = read_tlv_raw(input)?;
    Ok((val, rest))
}

fn read_tlv(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8]), String> {
    let (tag, val, rest) = read_tlv_raw(input)?;
    if tag != expected_tag {
        return Err(format!("unexpected ASN.1 tag 0x{tag:02x}"));
    }
    Ok((val, rest))
}

fn extract_common_name(mut name_seq: &[u8]) -> Option<String> {
    // OID 2.5.4.3 (commonName) = [0x55, 0x04, 0x03]
    const CN_OID: &[u8] = &[0x55, 0x04, 0x03];
    while !name_seq.is_empty() {
        let (set_val, rest) = read_tlv(name_seq, 0x31).ok()?;
        name_seq = rest;
        let mut s = set_val;
        while !s.is_empty() {
            let (atv, s_rest) = read_tlv(s, 0x30).ok()?;
            s = s_rest;
            let (oid, val_tlv) = read_tlv(atv, 0x06).ok()?;
            if oid == CN_OID {
                let (_, str_bytes, _) = read_tlv_raw(val_tlv).ok()?;
                return Some(String::from_utf8_lossy(str_bytes).to_string());
            }
        }
    }
    None
}

fn extract_san_dns_names(mut ext_seq: &[u8], out: &mut BTreeSet<String>) {
    // OID 2.5.29.17 (subjectAltName) = [0x55, 0x1D, 0x11]
    const SAN_OID: &[u8] = &[0x55, 0x1D, 0x11];
    while !ext_seq.is_empty() {
        let Ok((ext, rest)) = read_tlv(ext_seq, 0x30) else {
            break;
        };
        ext_seq = rest;
        let Ok((oid, mut erest)) = read_tlv(ext, 0x06) else {
            continue;
        };
        if oid != SAN_OID {
            continue;
        }
        // Optional critical BOOLEAN (0x01)
        if erest.first() == Some(&0x01) {
            if let Ok((_, r)) = read_tlv_any(erest) {
                erest = r;
            }
        }
        let Ok((octet, _)) = read_tlv(erest, 0x04) else {
            continue;
        };
        let Ok((mut gen_names, _)) = read_tlv(octet, 0x30) else {
            continue;
        };
        while !gen_names.is_empty() {
            let Ok((tag, val, g_rest)) = read_tlv_raw(gen_names) else {
                break;
            };
            gen_names = g_rest;
            // dNSName = context-specific primitive [2] = 0x82
            if tag == 0x82 {
                let s = String::from_utf8_lossy(val).trim().to_string();
                if !s.is_empty() {
                    out.insert(s);
                }
            }
        }
    }
}

fn parse_asn1_time(tag: u8, bytes: &[u8]) -> Option<DateTime<Utc>> {
    let s = std::str::from_utf8(bytes).ok()?.trim();
    match tag {
        // UTCTime: YYMMDDHHMMSSZ
        0x17 => {
            if s.len() < 13 || !s.ends_with('Z') {
                return None;
            }
            let yy: i32 = s[0..2].parse().ok()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            let mo: u32 = s[2..4].parse().ok()?;
            let da: u32 = s[4..6].parse().ok()?;
            let ho: u32 = s[6..8].parse().ok()?;
            let mi: u32 = s[8..10].parse().ok()?;
            let se: u32 = s[10..12].parse().ok()?;
            let d = NaiveDate::from_ymd_opt(year, mo, da)?;
            let dt = NaiveDateTime::new(d, chrono::NaiveTime::from_hms_opt(ho, mi, se)?);
            Some(Utc.from_utc_datetime(&dt))
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ
        0x18 => {
            if s.len() < 15 || !s.ends_with('Z') {
                return None;
            }
            let year: i32 = s[0..4].parse().ok()?;
            let mo: u32 = s[4..6].parse().ok()?;
            let da: u32 = s[6..8].parse().ok()?;
            let ho: u32 = s[8..10].parse().ok()?;
            let mi: u32 = s[10..12].parse().ok()?;
            let se: u32 = s[12..14].parse().ok()?;
            let d = NaiveDate::from_ymd_opt(year, mo, da)?;
            let dt = NaiveDateTime::new(d, chrono::NaiveTime::from_hms_opt(ho, mi, se)?);
            Some(Utc.from_utc_datetime(&dt))
        }
        _ => None,
    }
}
