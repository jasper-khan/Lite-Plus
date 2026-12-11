use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};

use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{header, HeaderValue, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Router;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{DateTime, Utc};
use serde_json::json;
use tokio::sync::{mpsc, watch, Mutex as AsyncMutex};
use tokio_rustls::rustls::server::{ClientHello, ResolvesServerCert};
use tokio_rustls::rustls::sign::CertifiedKey;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

use crate::database::config::ConfigStore;
use crate::nodemgt::models::*;
use crate::nodemgt::store::{template_kind_for_client, NodeMgtStore, StoreError, StoreResult};
use crate::nodemgt::sub;
use crate::utils::helper_ipc::{HelperClient, SubtplDocument, SubtplSelection};
use crate::utils::httpsserver::{self, HttpsManager};
use crate::utils::random;
use crate::web::state::AppState;

pub const SETTING_PUBLISH_NAME: &str = "sub_publish_name";
pub const SETTING_PUBLISH_USERINFO: &str = "sub_publish_userinfo";

const CONFIG_CACHE_TTL: Duration = Duration::from_secs(3);

const RESERVED_PATH_PREFIXES: &[&str] = &[
    "/api",
    "/admin",
    "/system-assets",
    "/assets",
    "/themes",
    "/.well-known",
    "/oauth",
    "/mcp",
];

// ============================================================================
// Builtin templates & client target resolution (1:1 nodemgt/subtpl/{builtin,target}.go)
// ============================================================================

const CLASH_DEFAULT: &str = r#"mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
proxies: []
proxy-groups:
  - name: PROXY
    type: select
    include-all: true
    proxies: [DIRECT]
rules:
  - MATCH,PROXY
"#;

const LOON_DEFAULT: &str = r#"[General]
ip-mode = v4-only
dns-server = system
allow-wifi-access = false

[Proxy]

[Proxy Group]
PROXY = select, __PROXY_NODES__

[Rule]
FINAL,PROXY
"#;

const SURGE_DEFAULT: &str = r#"[General]
loglevel = notify
dns-server = system

[Proxy]

[Proxy Group]
PROXY = select, __PROXY_NODES__

[Rule]
FINAL,PROXY
"#;

const SING_BOX_DEFAULT: &str = r#"{
  "log": {"level": "info"},
  "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890}],
  "outbounds": [
    {"type": "selector", "tag": "PROXY", "outbounds": ["__PROXY_NODES__", "DIRECT"]},
    {"type": "direct", "tag": "DIRECT"}
  ],
  "route": {"final": "PROXY"}
}"#;

pub fn builtin_templates() -> Vec<SubscriptionTemplate> {
    vec![
        SubscriptionTemplate {
            id: "builtin-clash".to_string(),
            name: "Mihomo / Clash".to_string(),
            kind: "clash".to_string(),
            content: CLASH_DEFAULT.to_string(),
            revision: 1,
            ..Default::default()
        },
        SubscriptionTemplate {
            id: "builtin-loon".to_string(),
            name: "Loon".to_string(),
            kind: "loon".to_string(),
            content: LOON_DEFAULT.to_string(),
            revision: 1,
            ..Default::default()
        },
        SubscriptionTemplate {
            id: "builtin-surge".to_string(),
            name: "Surge".to_string(),
            kind: "surge".to_string(),
            content: SURGE_DEFAULT.to_string(),
            revision: 1,
            ..Default::default()
        },
        SubscriptionTemplate {
            id: "builtin-sing-box".to_string(),
            name: "sing-box".to_string(),
            kind: "sing-box".to_string(),
            content: SING_BOX_DEFAULT.to_string(),
            revision: 1,
            ..Default::default()
        },
    ]
}

pub fn default_template(kind: &str) -> SubscriptionTemplate {
    builtin_templates()
        .into_iter()
        .find(|t| t.kind == kind)
        .unwrap_or_default()
}

pub fn normalize_client(raw: &str) -> Result<String, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "mihomo" | "clashmeta" | "clash-meta" => Ok("mihomo".to_string()),
        "clash" => Ok("clash".to_string()),
        "loon" => Ok("loon".to_string()),
        "surge" => Ok("surge".to_string()),
        "surge-mac" | "surgemac" => Ok("surge-mac".to_string()),
        "stash" => Ok("stash".to_string()),
        "sing-box" | "singbox" => Ok("sing-box".to_string()),
        "xray" | "v2ray" | "v2rayn" | "base64" | "shadowrocket" => Ok("v2ray".to_string()),
        _ => Err("unsupported subscription client".to_string()),
    }
}

pub fn detect_client(ua: &str) -> &'static str {
    let u = ua.to_ascii_lowercase();
    let trimmed = u.trim();
    const RULES: &[(&str, &[&str])] = &[
        ("loon", &["loon/", "loon "]),
        ("surge-mac", &["surge mac", "surgemac", "surge-mac"]),
        ("surge", &["surge/", "surge "]),
        ("stash", &["stash/", "stash "]),
        ("sing-box", &["sing-box", "singbox"]),
        ("v2ray", &["shadowrocket", "v2ray", "happ/"]),
        (
            "mihomo",
            &["mihomo", "clash.meta", "clashmeta", "clash-verge", "clash verge"],
        ),
        ("clash", &["clash/", "clash "]),
    ];
    for (client, markers) in RULES {
        for marker in *markers {
            if u.contains(marker) || trimmed == marker.trim_end_matches(['/', ' ']) {
                return client;
            }
        }
    }
    ""
}

pub fn resolve_target(
    target: &str,
    format: &str,
    ua: &str,
    fallback: &str,
    auto: bool,
) -> Result<SubtplSelection, String> {
    if !target.trim().is_empty() {
        let client = normalize_client(target)?;
        return Ok(SubtplSelection {
            client,
            legacy_format: String::new(),
        });
    }
    if format.trim().is_empty() && auto {
        let client = detect_client(ua);
        if !client.is_empty() {
            return Ok(SubtplSelection {
                client: client.to_string(),
                legacy_format: String::new(),
            });
        }
    }
    let mut fmt = format.to_string();
    if fmt.is_empty() {
        fmt = fallback.to_string();
    }
    if fmt.is_empty() {
        fmt = "xray".to_string();
    }
    let client = normalize_client(&fmt)?;
    let legacy_format = match fmt.trim().to_ascii_lowercase().as_str() {
        "xray" | "v2ray" | "v2rayn" | "base64" | "clash" | "sing-box" | "singbox" => fmt,
        _ => String::new(),
    };
    Ok(SubtplSelection {
        client,
        legacy_format,
    })
}

// ============================================================================
// SubConfig & Path helpers (1:1 nodemgt/subhttp/subhttp.go)
// ============================================================================

#[derive(Debug, Clone, Default)]
pub struct SubConfig {
    pub listen_port: i32,
    pub public_port: i32,
    pub path: String,
    pub public_host: String,
    pub domain: String,
    pub cert_path: String,
    pub key_path: String,
    pub reuse_https: bool,
}

impl SubConfig {
    pub fn tls(&self) -> bool {
        !self.cert_path.trim().is_empty() && !self.key_path.trim().is_empty()
    }

    pub fn validate_tls(&self) -> Result<(), String> {
        let cert_path = self.cert_path.trim();
        let key_path = self.key_path.trim();
        if self.reuse_https && (cert_path.is_empty() || key_path.is_empty()) {
            return Err("built-in https certificate required".to_string());
        }
        if cert_path.is_empty() && key_path.is_empty() {
            return Ok(());
        }
        if cert_path.is_empty() || key_path.is_empty() {
            return Err("subscription certificate and private key paths are required".to_string());
        }
        httpsserver::load_certified_key_files(cert_path, key_path)
            .map(|_| ())
            .map_err(|e| format!("subscription certificate: {e}"))
    }
}

pub fn setting_on(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

pub fn normalize_path(raw: &str) -> String {
    let mut path = raw.trim().replace('\\', "/");
    if path.is_empty() {
        return "/".to_string();
    }
    if !path.starts_with('/') {
        path.insert(0, '/');
    }
    if !path.ends_with('/') {
        path.push('/');
    }
    while path.contains("//") {
        path = path.replace("//", "/");
    }
    path
}

pub fn is_reserved_path(raw: &str) -> bool {
    let norm = normalize_path(raw).to_ascii_lowercase();
    if norm == "/" {
        return true;
    }
    has_reserved_prefix(&norm)
}

fn has_reserved_prefix(req_path: &str) -> bool {
    let lower = req_path.to_ascii_lowercase();
    for prefix in RESERVED_PATH_PREFIXES {
        if lower == *prefix || lower.starts_with(&format!("{prefix}/")) {
            return true;
        }
    }
    false
}

pub fn token_from_path(req_path: &str, prefix: &str) -> Option<String> {
    let prefix = normalize_path(prefix);
    let path = req_path.split_once('?').map(|(p, _)| p).unwrap_or(req_path);
    let rest = path.strip_prefix(&prefix)?.trim_matches('/');
    if rest.is_empty() || rest.contains('/') {
        return None;
    }
    Some(rest.to_string())
}

pub fn first_share_domain(domains: &[String]) -> String {
    let mut wildcard = String::new();
    for raw in domains {
        let domain = raw.trim();
        if domain.is_empty() || domain.eq_ignore_ascii_case("localhost") {
            continue;
        }
        if let Some(rest) = domain.strip_prefix("*.") {
            if wildcard.is_empty() {
                wildcard = rest.to_string();
            }
            continue;
        }
        return domain.to_string();
    }
    wildcard
}

pub fn public_url(cfg: &SubConfig, token: &str) -> String {
    let token = token.trim();
    if token.is_empty() {
        return String::new();
    }
    let path = format!("{}{}", normalize_path(&cfg.path), token);
    let mut host = cfg.public_host.trim().to_string();
    if host.is_empty() {
        return path;
    }
    let mut scheme = if cfg.tls() { "https" } else { "http" };
    let lower = host.to_ascii_lowercase();
    if lower.starts_with("https://") {
        scheme = "https";
        host = host[8..].to_string();
    } else if lower.starts_with("http://") {
        if !cfg.tls() {
            scheme = "http";
        }
        host = host[7..].to_string();
    }
    host = host.trim_end_matches('/').to_string();
    let port = public_share_port(cfg);
    if port > 0 && !host.contains(':') {
        host = format!("{host}:{port}");
    }
    format!("{scheme}://{host}{path}")
}

fn public_share_port(cfg: &SubConfig) -> i32 {
    if cfg.public_port > 0 && cfg.public_port <= 65535 {
        cfg.public_port
    } else if cfg.listen_port > 0 && cfg.listen_port <= 65535 {
        cfg.listen_port
    } else {
        0
    }
}

fn dedicated_listen(cfg: &SubConfig) -> bool {
    cfg.listen_port > 0 && cfg.listen_port <= 65535
}

// ============================================================================
// Metadata headers (1:1 nodemgt/subhttp/metadata.go)
// ============================================================================

#[derive(Default)]
struct SubscriptionMetadata {
    content_disposition: String,
    profile_title: String,
    user_info: String,
}

pub fn metadata_publish_flags(store: &NodeMgtStore) -> (bool, bool) {
    let name_raw = store.get_setting(SETTING_PUBLISH_NAME).unwrap_or_default();
    let info_raw = store
        .get_setting(SETTING_PUBLISH_USERINFO)
        .unwrap_or_default();
    (setting_on(&name_raw), setting_on(&info_raw))
}

fn load_subscription_metadata(
    store: &NodeMgtStore,
    user_id: &str,
    at: DateTime<Utc>,
) -> StoreResult<SubscriptionMetadata> {
    let user = store.get_user(user_id)?;
    if user.status != USER_ACTIVE {
        return Ok(SubscriptionMetadata::default());
    }
    if user.expires_at.map(|e| e <= at).unwrap_or(false) {
        return Ok(SubscriptionMetadata::default());
    }
    let plan = active_subscription_plan(store, user_id, at)?;
    let mut name = subscription_name_part(&user.username);
    if let Some(ref p) = plan {
        let plan_name = subscription_name_part(&p.name);
        if !plan_name.is_empty() {
            name.push_str(" · ");
            name.push_str(&plan_name);
        }
    }
    let mut meta = SubscriptionMetadata::default();
    if !name.is_empty() {
        meta.content_disposition = format_attachment_disposition(&name);
        meta.profile_title = format!("base64:{}", STANDARD.encode(name.as_bytes()));
    }
    if !user.shared_pool_id.trim().is_empty() || plan.as_ref().map(|p| p.shared_pool).unwrap_or(false)
    {
        return Ok(meta);
    }
    meta.user_info = format!(
        "upload=0; download={}; total={}",
        user.used_bytes.max(0),
        user.quota_bytes.max(0)
    );
    if let Some(exp) = user.expires_at {
        meta.user_info
            .push_str(&format!("; expire={}", exp.timestamp()));
    }
    Ok(meta)
}

fn active_subscription_plan(
    store: &NodeMgtStore,
    user_id: &str,
    at: DateTime<Utc>,
) -> StoreResult<Option<Plan>> {
    let assignments = store.list_assignments(user_id)?;
    for asg in assignments {
        if asg.starts_at > at || asg.ends_at.map(|e| e <= at).unwrap_or(false) {
            continue;
        }
        match store.get_plan(&asg.plan_id) {
            Ok(plan) => return Ok(Some(plan)),
            Err(e) if e.is_not_found() => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

fn subscription_name_part(value: &str) -> String {
    value
        .chars()
        .map(|r| {
            if r.is_control() {
                ' '
            } else if matches!(r, '/' | '\\' | '"' | '<' | '>' | '|' | '*' | '?') {
                '_'
            } else {
                r
            }
        })
        .collect::<String>()
        .trim()
        .to_string()
}

/// Formats `attachment; filename=...` matching Go's `mime.FormatMediaType` (RFC 2231 for UTF-8).
fn format_attachment_disposition(name: &str) -> String {
    let is_ascii = name.bytes().all(|b| (0x20..=0x7e).contains(&b));
    if is_ascii {
        let is_token = !name.is_empty()
            && name.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
                    )
            });
        if is_token {
            format!("attachment; filename={name}")
        } else {
            let escaped = name.replace('\\', "\\\\").replace('"', "\\\"");
            format!("attachment; filename=\"{escaped}\"")
        }
    } else {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let mut encoded = String::with_capacity(name.len() * 2);
        for b in name.bytes() {
            if b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
                )
            {
                encoded.push(b as char);
            } else {
                encoded.push('%');
                encoded.push(HEX[(b >> 4) as usize] as char);
                encoded.push(HEX[(b & 0x0f) as usize] as char);
            }
        }
        format!("attachment; filename*=utf-8''{encoded}")
    }
}

// ============================================================================
// SubHttpService (config cache, Generate, Gate middleware, dedicated server)
// ============================================================================

#[derive(Default)]
struct SubHttpCache {
    cfg: Option<(SubConfig, Instant)>,
    cert_path: String,
    cert_mod_time: Option<SystemTime>,
    cert_size: u64,
    cert_domains: Vec<String>,
    cert_valid: bool,
}

struct RunningSubServer {
    shutdown_tx: watch::Sender<bool>,
    handle: tokio::task::JoinHandle<()>,
}

#[derive(Debug, Clone, Default)]
pub struct GenerateRequest {
    pub target: String,
    pub format: String,
    pub user_agent: String,
    pub template: Option<SubscriptionTemplate>,
}

pub struct SubHttpService {
    pub store: Arc<NodeMgtStore>,
    pub config_store: Arc<ConfigStore>,
    pub helper: Arc<HelperClient>,
    cache: RwLock<SubHttpCache>,
    running: AsyncMutex<Option<RunningSubServer>>,
}

impl SubHttpService {
    pub fn new(
        store: Arc<NodeMgtStore>,
        config_store: Arc<ConfigStore>,
        helper: Arc<HelperClient>,
    ) -> Arc<Self> {
        let svc = Arc::new(Self {
            store: Arc::clone(&store),
            config_store,
            helper,
            cache: RwLock::new(SubHttpCache::default()),
            running: AsyncMutex::new(None),
        });
        let weak = Arc::downgrade(&svc);
        store.set_on_sub_setting_change(Arc::new(move || {
            if let Some(s) = weak.upgrade() {
                s.invalidate_cache();
            }
        }));
        svc
    }

    pub fn invalidate_cache(&self) {
        if let Ok(mut g) = self.cache.write() {
            *g = SubHttpCache::default();
        }
    }

    pub fn panel_certificate(&self) -> (String, String, Vec<String>) {
        let Ok(settings) = HttpsManager::load_settings(&self.config_store) else {
            return (String::new(), String::new(), Vec::new());
        };
        let cert_path = settings.https_certificate_path.trim().to_string();
        let key_path = settings.https_private_key_path.trim().to_string();
        let domains = if !cert_path.is_empty() {
            self.cached_certificate_domains(&cert_path)
        } else {
            Vec::new()
        };
        (cert_path, key_path, domains)
    }

    fn cached_certificate_domains(&self, cert_path: &str) -> Vec<String> {
        let meta = std::fs::metadata(cert_path).ok();
        let mod_time = meta.as_ref().and_then(|m| m.modified().ok());
        let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        if meta.is_some() {
            if let Ok(g) = self.cache.read() {
                if g.cert_valid
                    && g.cert_path == cert_path
                    && g.cert_mod_time == mod_time
                    && g.cert_size == size
                {
                    return g.cert_domains.clone();
                }
            }
        }
        let Ok(names) = httpsserver::certificate_domains(cert_path) else {
            return Vec::new();
        };
        if meta.is_some() {
            if let Ok(mut g) = self.cache.write() {
                g.cert_path = cert_path.to_string();
                g.cert_mod_time = mod_time;
                g.cert_size = size;
                g.cert_domains = names.clone();
                g.cert_valid = true;
            }
        }
        names
    }

    pub fn ensure_path(&self) -> StoreResult<String> {
        let raw = match self.store.get_setting("sub_path") {
            Ok(v) => v,
            Err(e) if e.is_not_found() => String::new(),
            Err(e) => return Err(e),
        };
        let mut path = normalize_path(&raw);
        if path == "/" {
            let suffix = hex::encode(random::random_bytes(4));
            path = normalize_path(&format!("/{suffix}"));
            self.store.set_setting("sub_path", &path)?;
        }
        Ok(path)
    }

    pub fn load_config(&self) -> StoreResult<SubConfig> {
        let now = Instant::now();
        if let Ok(g) = self.cache.read() {
            if let Some((ref cfg, exp)) = g.cfg {
                if now < exp {
                    return Ok(cfg.clone());
                }
            }
        }
        let cfg = self.load_config_uncached()?;
        if let Ok(mut g) = self.cache.write() {
            g.cfg = Some((cfg.clone(), Instant::now() + CONFIG_CACHE_TTL));
        }
        Ok(cfg)
    }

    fn load_config_uncached(&self) -> StoreResult<SubConfig> {
        let kv = self
            .store
            .get_settings_batch(&[
                "sub_path",
                "sub_listen_port",
                "sub_public_port",
                "sub_public_host",
                "sub_reuse_https",
                "sub_cert_path",
                "sub_key_path",
            ])
            .unwrap_or_default();
        let mut path = normalize_path(kv.get("sub_path").map(String::as_str).unwrap_or(""));
        if path == "/" {
            path = self.ensure_path()?;
        }
        let listen_port = kv
            .get("sub_listen_port")
            .and_then(|v| v.trim().parse::<i32>().ok())
            .unwrap_or(0);
        let public_port = kv
            .get("sub_public_port")
            .and_then(|v| v.trim().parse::<i32>().ok())
            .unwrap_or(0);
        let public_host = kv
            .get("sub_public_host")
            .map(|v| v.trim().to_string())
            .unwrap_or_default();
        let reuse_raw = kv.get("sub_reuse_https").map(String::as_str).unwrap_or("");
        let legacy_cert = kv.get("sub_cert_path").map(String::as_str).unwrap_or("");
        let legacy_key = kv.get("sub_key_path").map(String::as_str).unwrap_or("");
        let reuse = setting_on(reuse_raw)
            || (!legacy_cert.trim().is_empty() && !legacy_key.trim().is_empty());

        let (panel_cert, panel_key, panel_domains) = self.panel_certificate();
        let mut cfg = SubConfig {
            listen_port,
            public_port,
            path,
            public_host,
            domain: String::new(),
            cert_path: String::new(),
            key_path: String::new(),
            reuse_https: reuse,
        };
        if reuse {
            cfg.cert_path = panel_cert.trim().to_string();
            cfg.key_path = panel_key.trim().to_string();
            let domain = first_share_domain(&panel_domains);
            if !domain.is_empty() {
                cfg.domain = domain;
            }
        }
        Ok(cfg)
    }

    pub async fn expanded_extras(&self, user_id: &str, extra_urls: &str) -> Vec<String> {
        let links = self.store.list_user_extra_links(user_id).unwrap_or_default();
        let (out, status) = sub::expand_extras(&links, extra_urls, Some(Utc::now())).await;
        for row in status {
            if !row.id.is_empty() {
                let _ = self
                    .store
                    .record_user_extra_link_fetch(&row.id, &row.err, row.at);
            }
        }
        out
    }

    pub async fn generate(
        &self,
        row: &Subscription,
        req: GenerateRequest,
    ) -> StoreResult<SubtplDocument> {
        if !row.enabled {
            return Err(StoreError::user_disabled());
        }
        let user = self.store.get_user(&row.user_id)?;
        if user.status != USER_ACTIVE {
            return Err(StoreError::user_disabled());
        }
        if user.expires_at.map(|e| e <= Utc::now()).unwrap_or(false) {
            let _ = self.store.set_user_status(&user.id, USER_EXPIRED);
            return Err(StoreError::user_expired());
        }
        let selection = resolve_target(
            &req.target,
            &req.format,
            &req.user_agent,
            &row.format,
            row.auto_detect,
        )
        .map_err(StoreError::invalid)?;
        let nodes = sub::for_user(&self.store, &user)?;
        let extra = self.expanded_extras(&row.user_id, &row.extra_urls).await;
        let explicit_legacy = !req.format.trim().is_empty();
        if req.template.is_none() && (selection.client == "v2ray" || explicit_legacy) {
            let format = if selection.legacy_format.is_empty() {
                "xray"
            } else {
                selection.legacy_format.as_str()
            };
            let (body, ctype) =
                sub::render(format, &nodes, &extra).map_err(StoreError::invalid)?;
            return Ok(SubtplDocument {
                body,
                content_type: ctype,
                client: selection.client,
                template_id: String::new(),
                warnings: Vec::new(),
            });
        }
        let tpl = match req.template {
            Some(t) => Some(t),
            None => self
                .store
                .resolve_subscription_template(row, &selection.client)?,
        };
        if tpl.is_none() && !selection.legacy_format.is_empty() {
            let (body, ctype) = sub::render(&selection.legacy_format, &nodes, &extra)
                .map_err(StoreError::invalid)?;
            return Ok(SubtplDocument {
                body,
                content_type: ctype,
                client: selection.client,
                template_id: String::new(),
                warnings: Vec::new(),
            });
        }
        let kind = template_kind_for_client(&selection.client);
        let tpl = tpl.unwrap_or_else(|| default_template(kind));
        if tpl.kind != kind {
            return Err(StoreError::invalid("template kind does not match client"));
        }
        let params = json!({
            "client": selection.client,
            "template": {
                "id": tpl.id,
                "name": tpl.name,
                "kind": tpl.kind,
                "content": tpl.content,
                "revision": tpl.revision,
            },
            "nodes": nodes,
            "extra": extra,
        });
        self.helper
            .subtpl_render(params)
            .await
            .map_err(StoreError::internal)
    }

    pub async fn write_response(
        &self,
        token: &str,
        target: &str,
        format: &str,
        user_agent: &str,
    ) -> Response {
        let mut resp = match self.store.get_subscription_by_token(token) {
            Ok(row) if row.enabled => {
                let doc = match self
                    .generate(
                        &row,
                        GenerateRequest {
                            target: target.to_string(),
                            format: format.to_string(),
                            user_agent: user_agent.to_string(),
                            template: None,
                        },
                    )
                    .await
                {
                    Ok(d) => d,
                    Err(_) => return not_found_sub_response(),
                };
                let mut builder = Response::builder().status(StatusCode::OK);
                if let Ok(ct) = HeaderValue::from_str(&doc.content_type) {
                    builder = builder.header(header::CONTENT_TYPE, ct);
                }
                if let Ok(cl) = HeaderValue::from_str(&doc.client) {
                    builder = builder.header("X-Subscription-Client", cl);
                }
                let (publish_name, publish_userinfo) = metadata_publish_flags(&self.store);
                if publish_name || publish_userinfo {
                    if let Ok(meta) =
                        load_subscription_metadata(&self.store, &row.user_id, Utc::now())
                    {
                        if publish_name {
                            if !meta.content_disposition.is_empty() {
                                if let Ok(v) = HeaderValue::from_str(&meta.content_disposition) {
                                    builder = builder.header(header::CONTENT_DISPOSITION, v);
                                }
                            }
                            if !meta.profile_title.is_empty() {
                                if let Ok(v) = HeaderValue::from_str(&meta.profile_title) {
                                    builder = builder.header("Profile-Title", v);
                                }
                            }
                        }
                        if publish_userinfo && !meta.user_info.is_empty() {
                            if let Ok(v) = HeaderValue::from_str(&meta.user_info) {
                                builder = builder.header("Subscription-Userinfo", v);
                            }
                        }
                    }
                }
                builder
                    .body(Body::from(doc.body))
                    .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
            }
            _ => return not_found_sub_response(),
        };
        apply_sub_security_headers(resp.headers_mut());
        resp
    }

    pub async fn start(self: &Arc<Self>) -> Result<(), String> {
        let cfg = self.load_config().map_err(|e| e.to_string())?;
        self.apply(cfg).await
    }

    pub async fn reload(self: &Arc<Self>) -> Result<(), String> {
        self.invalidate_cache();
        self.start().await
    }

    pub async fn shutdown(&self) {
        let mut guard = self.running.lock().await;
        stop_running_locked(&mut guard).await;
    }

    pub async fn apply(self: &Arc<Self>, cfg: SubConfig) -> Result<(), String> {
        self.invalidate_cache();
        if dedicated_listen(&cfg) {
            cfg.validate_tls()?;
        }
        let mut guard = self.running.lock().await;
        stop_running_locked(&mut guard).await;
        if !dedicated_listen(&cfg) {
            return Ok(());
        }

        let (listeners, primary_addr) =
            httpsserver::bind_https_listeners(&format!(":{}", cfg.listen_port))
                .await
                .map_err(|e| format!("bind subscription port {}: {e}", cfg.listen_port))?;

        let tls_acceptor = if cfg.tls() {
            let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
            let certified =
                Arc::new(httpsserver::load_certified_key_files(&cfg.cert_path, &cfg.key_path)?);
            let resolver = Arc::new(StaticCertResolver(certified));
            let mut tls_cfg = ServerConfig::builder()
                .with_no_client_auth()
                .with_cert_resolver(resolver);
            tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            Some(TlsAcceptor::from(Arc::new(tls_cfg)))
        } else {
            None
        };

        let svc_clone = Arc::clone(self);
        let router = Router::new()
            .fallback(
                |State(svc): State<Arc<SubHttpService>>,
                 Query(params): Query<HashMap<String, String>>,
                 req: Request<Body>| async move {
                    let Ok(loaded) = svc.load_config() else {
                        return not_found_sub_response();
                    };
                    if is_reserved_path(&loaded.path) {
                        return not_found_sub_response();
                    }
                    let Some(token) = token_from_path(req.uri().path(), &loaded.path) else {
                        return not_found_sub_response();
                    };
                    let target = params.get("target").map(String::as_str).unwrap_or("");
                    let format = params.get("format").map(String::as_str).unwrap_or("");
                    let ua = req
                        .headers()
                        .get(header::USER_AGENT)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    svc.write_response(&token, target, format, ua).await
                },
            )
            .with_state(svc_clone);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = if let Some(acceptor) = tls_acceptor {
            tokio::spawn(async move {
                let (tls_tx, tls_rx) =
                    mpsc::channel::<(tokio_rustls::server::TlsStream<tokio::net::TcpStream>, SocketAddr)>(64);
                let mut serve_shutdown = shutdown_rx.clone();
                let ch_listener = SubChannelListener {
                    addr: primary_addr,
                    rx: tls_rx,
                };
                let serve_task = tokio::spawn(async move {
                    let _ = axum::serve(ch_listener, router)
                        .with_graceful_shutdown(async move {
                            let _ = serve_shutdown.wait_for(|&v| v).await;
                        })
                        .await;
                });
                let mut accept_tasks = Vec::with_capacity(listeners.len());
                for listener in listeners {
                    let acc = acceptor.clone();
                    let tx = tls_tx.clone();
                    let mut rx = shutdown_rx.clone();
                    accept_tasks.push(tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                _ = rx.wait_for(|&v| v) => break,
                                res = listener.accept() => {
                                    let Ok((stream, peer)) = res else { break; };
                                    let acc = acc.clone();
                                    let tx = tx.clone();
                                    tokio::spawn(async move {
                                        if let Ok(Ok(tls_stream)) = tokio::time::timeout(Duration::from_secs(10), acc.accept(stream)).await {
                                            let _ = tx.send((tls_stream, peer)).await;
                                        }
                                    });
                                }
                            }
                        }
                    }));
                }
                drop(tls_tx);
                for task in accept_tasks {
                    let _ = task.await;
                }
                let _ = tokio::time::timeout(Duration::from_secs(3), serve_task).await;
            })
        } else {
            tokio::spawn(async move {
                let mut serve_tasks = Vec::with_capacity(listeners.len());
                for listener in listeners {
                    let r = router.clone();
                    let mut rx = shutdown_rx.clone();
                    serve_tasks.push(tokio::spawn(async move {
                        let _ = axum::serve(listener, r)
                            .with_graceful_shutdown(async move {
                                let _ = rx.wait_for(|&v| v).await;
                            })
                            .await;
                    }));
                }
                for task in serve_tasks {
                    let _ = task.await;
                }
            })
        };

        *guard = Some(RunningSubServer {
            shutdown_tx,
            handle,
        });
        Ok(())
    }
}

async fn stop_running_locked(slot: &mut Option<RunningSubServer>) {
    if let Some(running) = slot.take() {
        let _ = running.shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(3), running.handle).await;
    }
}

fn apply_sub_security_headers(headers: &mut axum::http::HeaderMap) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::VARY, HeaderValue::from_static("User-Agent"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
}

fn not_found_sub_response() -> Response {
    let mut resp = (StatusCode::NOT_FOUND, "not found").into_response();
    apply_sub_security_headers(resp.headers_mut());
    resp
}

#[derive(Debug)]
struct StaticCertResolver(Arc<CertifiedKey>);

impl ResolvesServerCert for StaticCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

struct SubChannelListener<S> {
    addr: SocketAddr,
    rx: mpsc::Receiver<(S, SocketAddr)>,
}

impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static>
    axum::serve::Listener for SubChannelListener<S>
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

/// Axum middleware matching Go `subhttp.Gate()`.
pub async fn gate_middleware(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let path = req.uri().path();
    if has_reserved_prefix(path) {
        return next.run(req).await;
    }
    let Ok(cfg) = state.nodemgt_subhttp.load_config() else {
        return next.run(req).await;
    };
    if is_reserved_path(&cfg.path) {
        return next.run(req).await;
    }
    let Some(token) = token_from_path(path, &cfg.path) else {
        return next.run(req).await;
    };
    if dedicated_listen(&cfg) {
        return not_found_sub_response();
    }
    let mut target = String::new();
    let mut format = String::new();
    if let Some(q) = req.uri().query() {
        for (k, v) in form_urlencoded_pairs(q) {
            if k == "target" && target.is_empty() {
                target = v;
            } else if k == "format" && format.is_empty() {
                format = v;
            }
        }
    }
    let ua = req
        .headers()
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    state
        .nodemgt_subhttp
        .write_response(&token, &target, &format, ua)
        .await
}

fn form_urlencoded_pairs(q: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.push((decode_query_part(k), decode_query_part(v)));
    }
    out
}

fn decode_query_part(s: &str) -> String {
    let replaced = s.replace('+', " ");
    let bytes = replaced.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or(replaced)
}
