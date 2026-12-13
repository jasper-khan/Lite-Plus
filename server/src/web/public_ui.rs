use std::collections::HashMap;
use std::fs;
use std::io::Cursor;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};

use axum::body::Body;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use image::imageops::FilterType;
use image::ImageReader;
use regex::Regex;
use rust_embed::Embed;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::database::config::{self, ConfigStore};
use crate::web::auth::{build_cookie_header, get_cookie};
use crate::web::state::AppState;

#[derive(Embed)]
#[folder = "assets/systemUI"]
pub struct SystemUiAssets;

#[derive(Embed)]
#[folder = "assets/bundledThemes"]
pub struct BundledThemesAssets;

pub const DEFAULT_THEME: &str = "lite-theme";
pub const LEGACY_PUBLIC_THEME: &str = "nezha";
pub const LEGACY_DEFAULT_THEME: &str = "default";
pub const LEGACY_LITE_THEME: &str = "lite-theme-default";
pub const LANGUAGE_COOKIE_NAME: &str = "language";
pub const THEME_MANIFEST_FILE: &str = "Lite-theme.json";
pub const LEGACY_THEME_MANIFEST_FILE: &str = "komari-theme.json";

const THEME_SERVER_UUID_PLACEHOLDER: &str = "{uuid}";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThemeNavigation {
    pub server_detail_template: String,
    pub server_network_template: String,
    pub ping_task_parameter: String,
}

#[derive(Deserialize)]
struct ThemeNavigationManifest {
    #[serde(default)]
    navigation: ThemeNavigationManifestInner,
}

#[derive(Default, Deserialize)]
struct ThemeNavigationManifestInner {
    #[serde(default)]
    server_detail: String,
    #[serde(default)]
    server_network: String,
    #[serde(default)]
    ping_task_parameter: String,
}

pub fn active_theme_navigation(data_dir: &Path, cfg: &ConfigStore) -> ThemeNavigation {
    let theme_id = cfg.get_string_no_write(config::THEME_KEY, DEFAULT_THEME);
    let trimmed = theme_id.trim();
    if valid_theme_id(trimmed) {
        let base = data_dir.join("theme").join(trimmed);
        for name in theme_manifest_names() {
            if let Ok(bytes) = fs::read(base.join(name)) {
                if let Some(nav) = parse_theme_navigation(&bytes) {
                    return nav;
                }
            }
        }
    }
    bundled_theme_navigation(trimmed)
}

pub fn parse_theme_navigation(data: &[u8]) -> Option<ThemeNavigation> {
    let manifest: ThemeNavigationManifest = serde_json::from_slice(data).ok()?;
    let detail = manifest.navigation.server_detail.trim().to_string();
    if !valid_theme_server_route_template(&detail, false) {
        return None;
    }
    let mut network = manifest.navigation.server_network.trim().to_string();
    if !network.is_empty() && !valid_theme_server_route_template(&network, true) {
        network.clear();
    }
    let mut ping_param = manifest.navigation.ping_task_parameter.trim().to_string();
    if !ping_param.is_empty() && !valid_theme_query_parameter(&ping_param) {
        ping_param.clear();
    }
    Some(ThemeNavigation {
        server_detail_template: detail,
        server_network_template: network,
        ping_task_parameter: ping_param,
    })
}

pub fn bundled_theme_navigation(theme_id: &str) -> ThemeNavigation {
    match theme_id.trim() {
        DEFAULT_THEME | LEGACY_PUBLIC_THEME => ThemeNavigation {
            server_detail_template: "/server/{uuid}".to_string(),
            server_network_template: "/server/{uuid}?view=network".to_string(),
            ping_task_parameter: "ping_task".to_string(),
        },
        _ => ThemeNavigation {
            server_detail_template: "/instance/{uuid}".to_string(),
            server_network_template: String::new(),
            ping_task_parameter: String::new(),
        },
    }
}

const PATH_ESCAPE_SET: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

impl ThemeNavigation {
    pub fn server_detail_url(&self, uuid: &str, task_id: u64) -> String {
        self.server_url(&self.server_detail_template, uuid, task_id)
    }

    fn server_url(&self, template: &str, uuid: &str, task_id: u64) -> String {
        if !valid_theme_server_route_template(template, true) || uuid.trim().is_empty() {
            return "/".to_string();
        }
        let escaped_uuid = percent_encoding::utf8_percent_encode(uuid, PATH_ESCAPE_SET).to_string();
        let target = template.replacen(THEME_SERVER_UUID_PLACEHOLDER, &escaped_uuid, 1);
        let Ok(mut parsed) = url::Url::parse(&format!("http://lite.local{target}")) else {
            return "/".to_string();
        };
        if task_id > 0 && valid_theme_query_parameter(&self.ping_task_parameter) {
            let mut pairs: Vec<(String, String)> = parsed
                .query_pairs()
                .filter(|(k, _)| k != self.ping_task_parameter.as_str())
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            pairs.push((self.ping_task_parameter.clone(), task_id.to_string()));
            pairs.sort_by(|a, b| a.0.cmp(&b.0));
            let encoded = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(pairs)
                .finish();
            parsed.set_query(if encoded.is_empty() {
                None
            } else {
                Some(&encoded)
            });
        }
        let mut out = parsed.path().to_string();
        if let Some(q) = parsed.query() {
            if !q.is_empty() {
                out.push('?');
                out.push_str(q);
            }
        }
        out
    }
}

fn valid_theme_server_route_template(template: &str, allow_query: bool) -> bool {
    if template.matches(THEME_SERVER_UUID_PLACEHOLDER).count() != 1 || template.contains('\\') {
        return false;
    }
    let probe = template.replacen(THEME_SERVER_UUID_PLACEHOLDER, "node", 1);
    if probe.contains('{') || probe.contains('}') {
        return false;
    }
    if !probe.starts_with('/') || probe.starts_with("//") {
        return false;
    }
    if probe.contains('#') {
        return false;
    }
    let (path_part, query_part) = match probe.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (probe.as_str(), None),
    };
    if !allow_query && query_part.is_some() {
        return false;
    }
    clean_posix_path(path_part) == path_part
}

fn clean_posix_path(p: &str) -> String {
    let mut segs: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            s => segs.push(s),
        }
    }
    if segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segs.join("/"))
    }
}

fn valid_theme_query_parameter(parameter: &str) -> bool {
    !parameter.is_empty()
        && parameter
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

const THEME_BUNDLE_MIGRATION_KEY: &str = "theme_bundle_migration_v1";
const CURRENT_THEME_BUNDLE_MIGRATION: i64 = 12;
const ADMIN_APPLICATION_TITLE: &str = "Lite-Plus Monitor";

const LEGACY_DEFAULT_FAVICON_SHA256: [u8; 32] = [
    0xbd, 0x28, 0xc1, 0xec, 0x58, 0x09, 0x26, 0xbc, 0x3f, 0x5e, 0x9c, 0xb2, 0x72, 0x19, 0x76, 0xd9,
    0xeb, 0xad, 0xee, 0xfe, 0x22, 0x1b, 0xae, 0x77, 0x29, 0x4b, 0xf3, 0x38, 0x85, 0xc7, 0x1a, 0x69,
];

const THEME_CHANGE_RELOAD_SCRIPT: &str = r#"<script>(()=>{window.addEventListener("storage",(event)=>{if(event.key==="lite-active-theme-changed"||event.key==="komari-active-theme-changed"){window.location.reload();}});})();</script>"#;
const DOCUMENT_TITLE_SYNC_MARKER: &str = "data-lite-title-sync";
const PUBLIC_THEME_COLOR_SYNC_MARKER: &str = "data-lite-theme-color-sync";
const SYSTEM_SW_CLEANUP_MARKER: &str = "data-lite-sw-cleanup";
const SYSTEM_SW_CLEANUP_SCRIPT: &str = r#"<script data-lite-sw-cleanup>(()=>{try{if(navigator.serviceWorker){navigator.serviceWorker.getRegistrations().then((rs)=>rs.forEach((r)=>r.unregister()));}if(window.caches){caches.keys().then((keys)=>keys.forEach((k)=>caches.delete(k)));}}catch(e){}})();</script>"#;
const MOBILE_VIEWPORT_TAG: &str =
    r#"<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover" />"#;
const APPLE_STATUS_BAR_TAG: &str =
    r#"<meta name="apple-mobile-web-app-status-bar-style" content="default" />"#;
const PUBLIC_THEME_COLOR_SYNC_SCRIPT: &str = r##"<script data-lite-theme-color-sync>(()=>{try{const light="#FFFFFF";const dark="#161C24";let applying=false;const isDark=()=>{const root=document.documentElement;const body=document.body;return root.classList.contains("dark")||root.getAttribute("data-theme")==="dark"||!!(body&&(body.classList.contains("dark")||body.getAttribute("data-theme")==="dark"));};const color=()=>isDark()?dark:light;const apply=(replaceTag)=>{if(applying||!document.head)return;const hex=color();const current=document.querySelector('meta[name="theme-color"]');if(current&&(current.getAttribute("content")||"").toLowerCase()===hex.toLowerCase())return;applying=true;if(!replaceTag&&current){current.setAttribute("content",hex);applying=false;return;}document.querySelectorAll('meta[name="theme-color"]').forEach((el)=>el.remove());const meta=document.createElement("meta");meta.setAttribute("name","theme-color");meta.setAttribute("content",hex);document.head.appendChild(meta);applying=false;};const watch=(node)=>{if(!node)return;new MutationObserver(()=>apply(1)).observe(node,{attributes:true,attributeFilter:["class","data-theme"]});};apply(0);watch(document.documentElement);if(document.body)watch(document.body);else document.addEventListener("DOMContentLoaded",()=>{apply(0);watch(document.body);},{once:true});}catch(e){}})();</script>"##;

const THEME_SERVICE_WORKER_ALLOWED: &str = "/__lite_theme_sw/";
const THEME_PREVIEW_CARD_MAX_EDGE: u32 = 720;
const THEME_PREVIEW_CARD_QUALITY: u8 = 76;
const THEME_PREVIEW_MAX_PIXELS: u64 = 40_000_000;

#[derive(Serialize)]
struct WebAppManifest {
    id: String,
    name: String,
    short_name: String,
    description: String,
    start_url: String,
    scope: String,
    display: String,
    background_color: String,
    theme_color: String,
    orientation: String,
    icons: Vec<WebAppManifestIcon>,
}

#[derive(Serialize)]
struct WebAppManifestIcon {
    src: String,
    sizes: String,
    r#type: String,
    purpose: String,
}

#[derive(Hash, PartialEq, Eq, Clone)]
struct IndexCacheKey {
    mode: String,
    source: String,
    language: String,
    sitename: String,
    description: String,
    custom_head: String,
    custom_body: String,
}

fn index_cache() -> &'static RwLock<HashMap<IndexCacheKey, Vec<u8>>> {
    static CACHE: OnceLock<RwLock<HashMap<IndexCacheKey, Vec<u8>>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

pub fn theme_manifest_names() -> [&'static str; 2] {
    [THEME_MANIFEST_FILE, LEGACY_THEME_MANIFEST_FILE]
}

pub fn theme_manifest_missing_message() -> String {
    format!("主题配置文件 {THEME_MANIFEST_FILE} 或 {LEGACY_THEME_MANIFEST_FILE} 不存在")
}

pub fn theme_manifest_root_name(name: &str) -> Option<&'static str> {
    let clean = name.replace('\\', "/");
    let clean = clean.trim_start_matches("./").trim_start_matches('/');
    if clean == THEME_MANIFEST_FILE {
        Some(THEME_MANIFEST_FILE)
    } else if clean == LEGACY_THEME_MANIFEST_FILE {
        Some(LEGACY_THEME_MANIFEST_FILE)
    } else {
        None
    }
}

pub fn find_theme_manifest_in_dir(dir: &Path) -> Option<PathBuf> {
    for name in theme_manifest_names() {
        let p = dir.join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

pub fn valid_theme_id(theme_id: &str) -> bool {
    !theme_id.is_empty()
        && !theme_id.starts_with('.')
        && !theme_id.contains("..")
        && !theme_id.contains('/')
        && !theme_id.contains('\\')
}

pub fn is_local_theme_usable(data_dir: &Path, theme_id: &str) -> bool {
    if !valid_theme_id(theme_id) {
        return false;
    }
    let base = data_dir.join("theme").join(theme_id);
    if find_theme_manifest_in_dir(&base).is_none() {
        return false;
    }
    base.join("dist").join("index.html").is_file()
}

pub fn remove_legacy_default_favicon_if_matches(data_dir: &Path) {
    let path = data_dir.join("favicon.ico");
    if let Ok(data) = fs::read(&path) {
        let digest: [u8; 32] = Sha256::digest(&data).into();
        if digest == LEGACY_DEFAULT_FAVICON_SHA256 {
            let _ = fs::remove_file(&path);
        }
    }
}

pub fn ensure_bundled_themes(data_dir: &Path, cfg: &ConfigStore) -> Result<(), String> {
    let themes_dir = data_dir.join("theme");
    fs::create_dir_all(&themes_dir).map_err(|e| format!("create theme dir: {e}"))?;
    remove_legacy_default_favicon_if_matches(data_dir);

    let migrated = cfg.get_i64(THEME_BUNDLE_MIGRATION_KEY, 0);
    let mut current_theme = cfg.get_string(config::THEME_KEY, DEFAULT_THEME);
    if current_theme.is_empty()
        || current_theme == LEGACY_DEFAULT_THEME
        || current_theme == LEGACY_LITE_THEME
    {
        current_theme = DEFAULT_THEME.to_string();
    }

    if migrated < 1 {
        install_embedded_theme(data_dir, "Lite-theme", DEFAULT_THEME, false)?;
        current_theme = DEFAULT_THEME.to_string();
    }

    if (1..CURRENT_THEME_BUNDLE_MIGRATION).contains(&migrated) {
        let switch_to_lite = matches!(
            current_theme.as_str(),
            LEGACY_PUBLIC_THEME | LEGACY_DEFAULT_THEME | LEGACY_LITE_THEME | DEFAULT_THEME
        );
        if switch_to_lite || is_local_theme_usable(data_dir, DEFAULT_THEME) {
            install_embedded_theme(data_dir, "Lite-theme", DEFAULT_THEME, true)?;
        }
        if matches!(
            current_theme.as_str(),
            LEGACY_PUBLIC_THEME | LEGACY_DEFAULT_THEME | LEGACY_LITE_THEME
        ) {
            current_theme = DEFAULT_THEME.to_string();
        }
    }

    refresh_bundled_lite_theme_if_newer(data_dir)?;

    if !is_local_theme_usable(data_dir, &current_theme) {
        current_theme = local_theme_fallback(data_dir);
        if current_theme.is_empty() {
            install_embedded_theme(data_dir, "Lite-theme", DEFAULT_THEME, false)?;
            current_theme = DEFAULT_THEME.to_string();
        }
    }

    let mut updates = Map::new();
    updates.insert(config::THEME_KEY.to_string(), json!(current_theme));
    updates.insert(
        THEME_BUNDLE_MIGRATION_KEY.to_string(),
        json!(CURRENT_THEME_BUNDLE_MIGRATION),
    );
    cfg.set_many(&updates)
}

fn install_embedded_theme(
    data_dir: &Path,
    embedded_root: &str,
    theme_id: &str,
    replace: bool,
) -> Result<(), String> {
    if !replace && is_local_theme_usable(data_dir, theme_id) {
        return Ok(());
    }
    let themes_dir = data_dir.join("theme");
    fs::create_dir_all(&themes_dir).map_err(|e| e.to_string())?;
    let stage_dir = themes_dir.join(format!(
        ".{theme_id}-stage-{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&stage_dir).map_err(|e| e.to_string())?;

    let prefix = format!("{embedded_root}/");
    let mut wrote_any = false;
    for file_path in BundledThemesAssets::iter() {
        let Some(rel) = file_path.strip_prefix(&prefix) else {
            continue;
        };
        if rel.is_empty() {
            continue;
        }
        let Some(asset) = BundledThemesAssets::get(file_path.as_ref()) else {
            continue;
        };
        let target = stage_dir.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&target, asset.data.as_ref()).map_err(|e| e.to_string())?;
        wrote_any = true;
    }

    if !wrote_any {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(format!("embedded theme {embedded_root} has no assets"));
    }

    let final_dir = themes_dir.join(theme_id);
    let backup_dir = themes_dir.join(format!("{theme_id}.previous"));
    if backup_dir.exists() {
        let _ = fs::remove_dir_all(&backup_dir);
    }
    let had_prev = final_dir.exists();
    if had_prev {
        if let Err(e) = fs::rename(&final_dir, &backup_dir) {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(format!("move previous theme aside: {e}"));
        }
    }
    if let Err(e) = fs::rename(&stage_dir, &final_dir) {
        if had_prev {
            let _ = fs::rename(&backup_dir, &final_dir);
        }
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(format!("activate embedded theme: {e}"));
    }
    if had_prev {
        let _ = fs::remove_dir_all(&backup_dir);
    }
    Ok(())
}

fn theme_manifest_version(content: &[u8]) -> String {
    serde_json::from_slice::<Value>(content)
        .ok()
        .and_then(|v| v.get("version").and_then(Value::as_str).map(|s| s.trim().to_string()))
        .unwrap_or_default()
}

fn parse_theme_version(value: &str) -> Option<[u32; 3]> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?").unwrap());
    let mut s = value.trim();
    if s.starts_with('v') || s.starts_with('V') {
        s = &s[1..];
    }
    let cap = re.captures(s)?;
    let p = |i: usize| -> u32 {
        cap.get(i)
            .and_then(|m| m.as_str().parse::<u32>().ok())
            .unwrap_or(0)
    };
    Some([p(1), p(2), p(3)])
}

fn theme_version_newer(candidate: &str, installed: &str) -> bool {
    match (parse_theme_version(candidate), parse_theme_version(installed)) {
        (Some(next), Some(curr)) => next > curr,
        _ => candidate != installed,
    }
}

fn refresh_bundled_lite_theme_if_newer(data_dir: &Path) -> Result<(), String> {
    if !is_local_theme_usable(data_dir, DEFAULT_THEME) {
        return Ok(());
    }
    let embedded = theme_manifest_names()
        .iter()
        .find_map(|name| {
            BundledThemesAssets::get(&format!("Lite-theme/{name}"))
                .map(|f| theme_manifest_version(f.data.as_ref()))
                .filter(|v| !v.is_empty())
        })
        .unwrap_or_default();
    let installed = find_theme_manifest_in_dir(&data_dir.join("theme").join(DEFAULT_THEME))
        .and_then(|p| fs::read(p).ok())
        .map(|b| theme_manifest_version(&b))
        .unwrap_or_default();
    if !embedded.is_empty() && theme_version_newer(&embedded, &installed) {
        install_embedded_theme(data_dir, "Lite-theme", DEFAULT_THEME, true)?;
    }
    Ok(())
}

fn local_theme_fallback(data_dir: &Path) -> String {
    if is_local_theme_usable(data_dir, DEFAULT_THEME) {
        return DEFAULT_THEME.to_string();
    }
    let Ok(entries) = fs::read_dir(data_dir.join("theme")) else {
        return String::new();
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with('.') && entry.path().is_dir() && is_local_theme_usable(data_dir, &name)
        {
            return name;
        }
    }
    String::new()
}

// --- HTTP Handlers ---

pub async fn serve_favicon(State(state): State<Arc<AppState>>) -> Response {
    let local_favicon = state.db.data_dir.join("favicon.ico");
    if let Ok(bytes) = fs::read(&local_favicon) {
        return make_binary_response(
            StatusCode::OK,
            content_type_for_path("favicon.ico"),
            bytes,
            true,
            None,
        );
    }
    let theme_id = state
        .config
        .get_string_no_write(config::THEME_KEY, DEFAULT_THEME);
    if let Some((bytes, mime)) = get_public_file(&state.db.data_dir, &theme_id, "dist/favicon.ico")
    {
        return make_binary_response(StatusCode::OK, &mime, bytes, true, None);
    }
    if let Some((bytes, mime)) = embedded_system_file("dist/favicon.ico") {
        return make_binary_response(StatusCode::OK, &mime, bytes, true, None);
    }
    StatusCode::NOT_FOUND.into_response()
}

pub async fn serve_manifest(State(state): State<Arc<AppState>>) -> Response {
    let sitename = state
        .config
        .get_string_no_write(config::SITENAME_KEY, config::DEFAULT_SITENAME);
    let description = state
        .config
        .get_string_no_write(config::DESCRIPTION_KEY, config::DEFAULT_SITE_DESCRIPTION);
    let manifest = render_web_app_manifest(&sitename, &description);
    let mut resp = (StatusCode::OK, axum::Json(manifest)).into_response();
    set_no_store_headers(resp.headers_mut());
    resp
}

pub async fn serve_system_asset(
    State(state): State<Arc<AppState>>,
    AxumPath(raw_path): AxumPath<String>,
) -> Response {
    let clean = clean_slash_path(&raw_path);
    if clean == "manifest.json" {
        return serve_manifest(State(state)).await;
    }
    let rel = format!("dist/{clean}");
    let Some((bytes, mime)) = embedded_system_file(&rel) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let req_path = format!("/system-assets/{clean}");
    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, &mime)
        .body(Body::from(bytes))
        .unwrap();
    set_static_cache_headers(resp.headers_mut(), &req_path);
    if is_javascript_path(&req_path, &mime) {
        resp.headers_mut().insert(
            "service-worker-allowed",
            HeaderValue::from_static("/system-assets/"),
        );
    }
    resp
}

pub async fn serve_theme_asset(
    State(state): State<Arc<AppState>>,
    AxumPath((theme_id, raw_path)): AxumPath<(String, String)>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if !valid_theme_id(&theme_id) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let clean = clean_slash_path(&raw_path);
    let Some(local_path) = safe_join(&state.db.data_dir.join("theme").join(&theme_id), &clean)
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(meta) = fs::metadata(&local_path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if meta.is_dir() {
        return StatusCode::NOT_FOUND.into_response();
    }

    let mut serve_path = local_path.clone();
    if query.get("card").map(String::as_str) == Some("1") && is_preview_image_path(&clean) {
        if let Ok(Some(card_path)) =
            ensure_theme_preview_card_file(&state.db.data_dir, &theme_id, &clean, &meta)
        {
            serve_path = card_path;
        }
    }

    let Ok(bytes) = fs::read(&serve_path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mime = content_type_for_path(&serve_path.to_string_lossy()).to_string();
    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, &mime)
        .body(Body::from(bytes))
        .unwrap();
    set_theme_static_cache_headers(resp.headers_mut(), &serve_path.to_string_lossy());
    if is_javascript_path(&format!("/{clean}"), &mime) {
        resp.headers_mut().insert(
            "service-worker-allowed",
            HeaderValue::from_static(THEME_SERVICE_WORKER_ALLOWED),
        );
    }
    resp
}

pub async fn spa_fallback(State(state): State<Arc<AppState>>, req: Request<Body>) -> Response {
    if *req.method() != Method::GET {
        return StatusCode::NOT_FOUND.into_response();
    }

    let req_path = req.uri().path().to_string();
    let raw_query = req.uri().query().unwrap_or("").to_string();
    let headers = req.headers().clone();

    let maybe_temp_cookie = check_temp_key_query(&raw_query, &state.config);

    if is_legacy_admin_dashboard_path(&req_path) || is_vendored_legacy_admin_app_document(&req_path)
    {
        let mut target = "/admin".to_string();
        if !raw_query.is_empty() {
            target.push('?');
            target.push_str(&raw_query);
        }
        let mut resp = crate::web::auth::redirect_found(&target);
        apply_privileged_page_headers(resp.headers_mut());
        resp.headers_mut()
            .insert("clear-site-data", HeaderValue::from_static("\"cache\""));
        if let Some(cookie) = maybe_temp_cookie {
            resp.headers_mut().append(header::SET_COOKIE, cookie);
        }
        return resp;
    }

    if is_root_service_worker_path(&req_path) {
        let mut resp = StatusCode::NOT_FOUND.into_response();
        set_no_store_headers(resp.headers_mut());
        return resp;
    }

    let mut resp = if req_path == "/index.html" {
        render_index_response(&state, &req_path, &headers)
    } else {
        let theme_id = state
            .config
            .get_string_no_write(config::THEME_KEY, DEFAULT_THEME);
        let dist_rel = format!("dist/{}", clean_slash_path(&req_path));
        if !is_private_application_path(&req_path) {
            if let Some((bytes, mime)) = get_public_file(&state.db.data_dir, &theme_id, &dist_rel) {
                let mut r = Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, &mime)
                    .body(Body::from(bytes))
                    .unwrap();
                set_static_cache_headers(r.headers_mut(), &req_path);
                if is_javascript_path(&req_path, &mime) {
                    r.headers_mut().insert(
                        "service-worker-allowed",
                        HeaderValue::from_static(THEME_SERVICE_WORKER_ALLOWED),
                    );
                }
                r
            } else if has_non_html_ext(&req_path) {
                StatusCode::NOT_FOUND.into_response()
            } else {
                render_index_response(&state, &req_path, &headers)
            }
        } else if has_non_html_ext(&req_path) {
            StatusCode::NOT_FOUND.into_response()
        } else {
            render_index_response(&state, &req_path, &headers)
        }
    };

    if let Some(cookie) = maybe_temp_cookie {
        resp.headers_mut().append(header::SET_COOKIE, cookie);
    }
    resp
}

pub async fn install_mode_fallback(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
) -> Response {
    if req.uri().path().starts_with("/api") {
        return crate::web::auth::respond_error(
            StatusCode::NOT_FOUND,
            "Not found in install mode",
        );
    }
    spa_fallback(State(state), req).await
}

fn check_temp_key_query(raw_query: &str, cfg: &ConfigStore) -> Option<HeaderValue> {
    if raw_query.is_empty() {
        return None;
    }
    let mut temp_key = None;
    for (k, v) in url::form_urlencoded::parse(raw_query.as_bytes()) {
        if k == "temp_key" {
            temp_key = Some(v.into_owned());
            break;
        }
    }
    let temp_key = temp_key?;
    if temp_key.is_empty() {
        return None;
    }
    let expire_at = cfg.get_i64_no_write(config::TEMPORY_SHARE_TOKEN_EXPIRE_AT_KEY, 0);
    let allow_key = cfg.get_string_no_write(config::TEMPORY_SHARE_TOKEN_KEY, "");
    if allow_key.is_empty() || temp_key != allow_key {
        return None;
    }
    let now = Utc::now().timestamp();
    if expire_at < now {
        return None;
    }
    let expire_seconds = expire_at - now;
    if expire_seconds <= 0 {
        return None;
    }
    Some(build_cookie_header(
        "temp_key",
        &temp_key,
        expire_seconds,
        false,
        false,
        false,
    ))
}

fn render_index_response(state: &AppState, req_path: &str, headers: &HeaderMap) -> Response {
    let private_app = is_private_application_path(req_path);
    let theme_id = state
        .config
        .get_string_no_write(config::THEME_KEY, DEFAULT_THEME);
    let sitename = state
        .config
        .get_string_no_write(config::SITENAME_KEY, config::DEFAULT_SITENAME);
    let description = state
        .config
        .get_string_no_write(config::DESCRIPTION_KEY, config::DEFAULT_SITE_DESCRIPTION);
    let custom_head = state.config.get_string_no_write(config::CUSTOM_HEAD_KEY, "");
    let custom_body = state.config.get_string_no_write(config::CUSTOM_BODY_KEY, "");

    let mode = if private_app {
        if is_admin_application_path(req_path) {
            "admin"
        } else {
            "private"
        }
    } else {
        "public"
    };

    let normalized_lang = get_cookie(headers, LANGUAGE_COOKIE_NAME)
        .map(|l| normalize_html_language(&l))
        .unwrap_or_default();

    let source_id = index_source_identity(&state.db.data_dir, private_app, &theme_id);
    let cache_key = IndexCacheKey {
        mode: mode.to_string(),
        source: source_id,
        language: normalized_lang.clone(),
        sitename: sitename.clone(),
        description: description.clone(),
        custom_head: if private_app {
            String::new()
        } else {
            custom_head.clone()
        },
        custom_body: if private_app {
            String::new()
        } else {
            custom_body.clone()
        },
    };

    if let Some(hit) = index_cache().read().unwrap().get(&cache_key).cloned() {
        let mut resp = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .body(Body::from(hit))
            .unwrap();
        if private_app {
            apply_privileged_page_headers(resp.headers_mut());
        } else {
            set_no_store_headers(resp.headers_mut());
        }
        return resp;
    }

    let raw_bytes = if private_app {
        embedded_system_file("dist/index.html").map(|(b, _)| b)
    } else {
        get_public_file(&state.db.data_dir, &theme_id, "dist/index.html").map(|(b, _)| b)
    };

    let Some(content) = raw_bytes else {
        return (StatusCode::NOT_FOUND, "Application index is unavailable.").into_response();
    };

    let mut html_str = String::from_utf8_lossy(&content).into_owned();
    if !normalized_lang.is_empty() {
        html_str = replace_html_language(&html_str, &normalized_lang);
    }
    if private_app {
        let title = if mode == "admin" {
            ADMIN_APPLICATION_TITLE
        } else {
            sitename.as_str()
        };
        html_str = render_system_application_identity(&html_str, title);
    } else {
        html_str = render_application_identity(&html_str, &sitename);
        html_str = inject_custom_html(&html_str, &custom_head, &custom_body);
        html_str = inject_site_description(&html_str, &description);
        html_str = inject_theme_change_reload(&html_str);
    }

    let final_bytes = html_str.into_bytes();
    {
        let mut cache = index_cache().write().unwrap();
        if cache.len() >= 64 {
            cache.clear();
        }
        cache.insert(cache_key, final_bytes.clone());
    }

    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(Body::from(final_bytes))
        .unwrap();
    if private_app {
        apply_privileged_page_headers(resp.headers_mut());
    } else {
        set_no_store_headers(resp.headers_mut());
    }
    resp
}

// --- HTML Transformation helpers (1:1 with web/public/public.go) ---

pub fn render_document_title(html_str: &str, title: &str) -> String {
    static TITLE_RE: OnceLock<Regex> = OnceLock::new();
    let title_re = TITLE_RE.get_or_init(|| Regex::new(r"(?is)<title(?:\s[^>]*)?>.*?</title\s*>").unwrap());
    let head_re = head_close_re();
    let clean = if title.trim().is_empty() {
        config::DEFAULT_SITENAME
    } else {
        title.trim()
    };
    let tag = format!("<title>{}</title>", escape_html(clean));
    if let Some(m) = title_re.find(html_str) {
        format!("{}{}{}", &html_str[..m.start()], tag, &html_str[m.end()..])
    } else if let Some(m) = head_re.find(html_str) {
        format!("{}{}{}", &html_str[..m.start()], tag, &html_str[m.start()..])
    } else {
        format!("{tag}{html_str}")
    }
}

pub fn render_public_document_title(html_str: &str, title: &str) -> String {
    let html_str = render_document_title(html_str, title);
    if html_str.contains(DOCUMENT_TITLE_SYNC_MARKER) {
        return html_str;
    }
    let clean = if title.trim().is_empty() {
        config::DEFAULT_SITENAME
    } else {
        title.trim()
    };
    let encoded = serde_json::to_string(clean).unwrap_or_else(|_| "\"Lite-Plus\"".to_string());
    let script = format!(
        r#"<script {DOCUMENT_TITLE_SYNC_MARKER}>(()=>{{const expectedTitle={encoded};const syncTitle=()=>{{if(document.title!==expectedTitle){{document.title=expectedTitle;}}}};syncTitle();if(document.head){{new MutationObserver(syncTitle).observe(document.head,{{childList:true,subtree:true,characterData:true}});}}}})();</script>"#
    );
    insert_before_body_close(&html_str, &script)
}

pub fn render_application_identity(html_str: &str, title: &str) -> String {
    render_application_identity_with_title(html_str, title, true)
}

pub fn render_system_application_identity(html_str: &str, title: &str) -> String {
    let rendered = render_application_identity_with_title(html_str, title, false);
    if rendered.contains(SYSTEM_SW_CLEANUP_MARKER) {
        return rendered;
    }
    insert_before_head_or_body(&rendered, SYSTEM_SW_CLEANUP_SCRIPT)
}

fn render_application_identity_with_title(
    html_str: &str,
    title: &str,
    synchronize_title: bool,
) -> String {
    static VIEWPORT_RE: OnceLock<Regex> = OnceLock::new();
    static STATUS_BAR_RE: OnceLock<Regex> = OnceLock::new();
    static APPLE_TITLE_RE: OnceLock<Regex> = OnceLock::new();
    static ICON_RE: OnceLock<Regex> = OnceLock::new();
    static APPLE_ICON_RE: OnceLock<Regex> = OnceLock::new();

    let viewport_re = VIEWPORT_RE
        .get_or_init(|| Regex::new(r#"(?is)<meta\s+[^>]*name\s*=\s*["']viewport["'][^>]*>"#).unwrap());
    let status_bar_re = STATUS_BAR_RE.get_or_init(|| {
        Regex::new(r#"(?is)<meta\s+[^>]*name\s*=\s*["']apple-mobile-web-app-status-bar-style["'][^>]*>"#).unwrap()
    });
    let apple_title_re = APPLE_TITLE_RE.get_or_init(|| {
        Regex::new(r#"(?is)<meta\s+[^>]*name\s*=\s*["']apple-mobile-web-app-title["'][^>]*>"#).unwrap()
    });
    let icon_re = ICON_RE.get_or_init(|| {
        Regex::new(r#"(?is)<link\s+[^>]*rel\s*=\s*["'](?:shortcut\s+)?icon["'][^>]*>"#).unwrap()
    });
    let apple_icon_re = APPLE_ICON_RE.get_or_init(|| {
        Regex::new(r#"(?is)<link\s+[^>]*rel\s*=\s*["']apple-touch-icon["'][^>]*>"#).unwrap()
    });

    let clean_title = if title.trim().is_empty() {
        config::DEFAULT_SITENAME
    } else {
        title.trim()
    };

    let mut out = replace_or_insert_head_tag(html_str, MOBILE_VIEWPORT_TAG, viewport_re);
    out = replace_or_insert_head_tag(&out, APPLE_STATUS_BAR_TAG, status_bar_re);

    out = if synchronize_title {
        render_public_document_title(&out, clean_title)
    } else {
        render_document_title(&out, clean_title)
    };

    let apple_title = format!(
        r#"<meta name="apple-mobile-web-app-title" content="{}" />"#,
        escape_html(clean_title)
    );
    out = replace_or_insert_head_tag(&out, &apple_title, apple_title_re);

    out = icon_re.replace_all(&out, "").into_owned();
    out = apple_icon_re.replace_all(&out, "").into_owned();
    let icons = r#"<link rel="icon" href="/favicon.ico" /><link rel="apple-touch-icon" href="/favicon.ico" />"#;
    if let Some(m) = head_close_re().find(&out) {
        out = format!("{}{}{}", &out[..m.start()], icons, &out[m.start()..]);
    }
    if synchronize_title && !out.contains(PUBLIC_THEME_COLOR_SYNC_MARKER) {
        out = insert_before_head_or_body(&out, PUBLIC_THEME_COLOR_SYNC_SCRIPT);
    }
    out
}

pub fn inject_custom_html(html_str: &str, custom_head: &str, custom_body: &str) -> String {
    let out = insert_before_body_close(html_str, custom_body);
    if let Some(m) = head_close_re().find(&out) {
        format!("{}{}{}", &out[..m.start()], custom_head, &out[m.start()..])
    } else {
        format!("{custom_head}{out}")
    }
}

pub fn inject_site_description(html_str: &str, description: &str) -> String {
    let mut out = html_str.to_string();
    for placeholder in [config::DEFAULT_SITE_DESCRIPTION, "A simple server monitor tool."] {
        out = out.replace(placeholder, description);
    }
    out
}

pub fn inject_theme_change_reload(html_str: &str) -> String {
    if html_str.contains(THEME_CHANGE_RELOAD_SCRIPT) {
        return html_str.to_string();
    }
    if let Some(idx) = html_str.find("</body>") {
        format!(
            "{}{}{}",
            &html_str[..idx],
            THEME_CHANGE_RELOAD_SCRIPT,
            &html_str[idx..]
        )
    } else {
        format!("{html_str}{THEME_CHANGE_RELOAD_SCRIPT}")
    }
}

fn replace_or_insert_head_tag(html_str: &str, tag: &str, re: &Regex) -> String {
    if re.is_match(html_str) {
        return re.replace_all(html_str, tag).into_owned();
    }
    if let Some(m) = head_close_re().find(html_str) {
        format!("{}{}{}", &html_str[..m.start()], tag, &html_str[m.start()..])
    } else {
        format!("{tag}{html_str}")
    }
}

fn insert_before_body_close(html_str: &str, snippet: &str) -> String {
    if snippet.is_empty() {
        return html_str.to_string();
    }
    if let Some(m) = body_close_re().find(html_str) {
        format!("{}{}{}", &html_str[..m.start()], snippet, &html_str[m.start()..])
    } else {
        format!("{html_str}{snippet}")
    }
}

fn insert_before_head_or_body(html_str: &str, snippet: &str) -> String {
    if let Some(m) = head_close_re().find(html_str) {
        format!("{}{}{}", &html_str[..m.start()], snippet, &html_str[m.start()..])
    } else {
        insert_before_body_close(html_str, snippet)
    }
}

fn head_close_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)</head\s*>").unwrap())
}

fn body_close_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)</body\s*>").unwrap())
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn normalize_html_language(raw: &str) -> String {
    let lang = raw.trim().replace('_', "-");
    if lang.len() < 2 || lang.len() > 32 {
        return String::new();
    }
    if lang
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        lang
    } else {
        String::new()
    }
}

fn replace_html_language(html_str: &str, language: &str) -> String {
    let lang = normalize_html_language(language);
    if lang.is_empty() {
        return html_str.to_string();
    }
    for (old, new) in [
        (r#"<html lang="en">"#, format!(r#"<html lang="{lang}">"#)),
        ("<html lang='en'>", format!("<html lang='{lang}'>")),
        ("<html>", format!(r#"<html lang="{lang}">"#)),
    ] {
        if html_str.contains(old) {
            return html_str.replacen(old, &new, 1);
        }
    }
    html_str.to_string()
}

fn render_web_app_manifest(sitename: &str, description: &str) -> WebAppManifest {
    let name = if sitename.trim().is_empty() {
        config::DEFAULT_SITENAME.to_string()
    } else {
        sitename.trim().to_string()
    };
    let desc = if description.trim().is_empty() {
        config::DEFAULT_SITE_DESCRIPTION.to_string()
    } else {
        description.trim().to_string()
    };
    WebAppManifest {
        id: "/".into(),
        name: name.clone(),
        short_name: name,
        description: desc,
        start_url: "/".into(),
        scope: "/".into(),
        display: "standalone".into(),
        background_color: "#ffffff".into(),
        theme_color: "#2563eb".into(),
        orientation: "portrait-primary".into(),
        icons: vec![WebAppManifestIcon {
            src: "/favicon.ico".into(),
            sizes: "any".into(),
            r#type: "image/x-icon".into(),
            purpose: "any".into(),
        }],
    }
}

// --- File helpers & preview cards ---

fn clean_slash_path(raw: &str) -> String {
    let norm = raw.replace('\\', "/");
    let mut segs = Vec::new();
    for seg in norm.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            segs.pop();
            continue;
        }
        segs.push(seg);
    }
    segs.join("/")
}

pub fn safe_join(base: &Path, rel: &str) -> Option<PathBuf> {
    let mut candidate = base.to_path_buf();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(p) => candidate.push(p),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(candidate)
}

fn embedded_system_file(rel: &str) -> Option<(Vec<u8>, String)> {
    let clean = clean_slash_path(rel);
    let asset = SystemUiAssets::get(&clean)?;
    Some((
        asset.data.into_owned(),
        content_type_for_path(&clean).to_string(),
    ))
}

fn embedded_bundled_theme_file(rel: &str) -> Option<(Vec<u8>, String)> {
    let clean = clean_slash_path(rel);
    let full = format!("Lite-theme/{clean}");
    let asset = BundledThemesAssets::get(&full)?;
    Some((
        asset.data.into_owned(),
        content_type_for_path(&clean).to_string(),
    ))
}

fn get_public_file(data_dir: &Path, theme_id: &str, rel: &str) -> Option<(Vec<u8>, String)> {
    if is_local_theme_usable(data_dir, theme_id) {
        let base = data_dir.join("theme").join(theme_id);
        let p = safe_join(&base, &clean_slash_path(rel))?;
        if p.is_file() {
            let bytes = fs::read(&p).ok()?;
            return Some((bytes, content_type_for_path(&p.to_string_lossy()).to_string()));
        }
        return None;
    }
    embedded_bundled_theme_file(rel)
}

fn index_source_identity(data_dir: &Path, private_app: bool, theme_id: &str) -> String {
    if private_app {
        return "embedded:systemUI".to_string();
    }
    if is_local_theme_usable(data_dir, theme_id) {
        let p = data_dir
            .join("theme")
            .join(theme_id)
            .join("dist")
            .join("index.html");
        if let Ok(meta) = fs::metadata(&p) {
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            return format!("local:{}:{}:{}", p.display(), mtime, meta.len());
        }
    }
    "embedded:bundledThemes/Lite-theme".to_string()
}

pub fn content_type_for_path(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".ico") {
        return "image/x-icon";
    }
    if lower.ends_with(".js") || lower.ends_with(".mjs") || lower.ends_with(".cjs") {
        return "text/javascript; charset=utf-8";
    }
    if lower.ends_with(".css") {
        return "text/css; charset=utf-8";
    }
    if lower.ends_with(".html") || lower.ends_with(".htm") {
        return "text/html; charset=utf-8";
    }
    if lower.ends_with(".json") {
        return "application/json; charset=utf-8";
    }
    if lower.ends_with(".svg") {
        return "image/svg+xml";
    }
    if lower.ends_with(".png") {
        return "image/png";
    }
    if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        return "image/jpeg";
    }
    if lower.ends_with(".webp") {
        return "image/webp";
    }
    if lower.ends_with(".gif") {
        return "image/gif";
    }
    if lower.ends_with(".woff2") {
        return "font/woff2";
    }
    if lower.ends_with(".woff") {
        return "font/woff";
    }
    mime_guess::from_path(path)
        .first_raw()
        .unwrap_or("application/octet-stream")
}

fn is_preview_image_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [".png", ".jpg", ".jpeg", ".webp", ".gif"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

pub fn preview_card_jpeg(src: &[u8]) -> Result<Option<Vec<u8>>, String> {
    if src.is_empty() {
        return Err("empty image".to_string());
    }
    let (w, h) = ImageReader::new(Cursor::new(src))
        .with_guessed_format()
        .map_err(|e| format!("decode image header: {e}"))?
        .into_dimensions()
        .map_err(|e| format!("decode image header: {e}"))?;
    if w == 0 || h == 0 || (w as u64) * (h as u64) > THEME_PREVIEW_MAX_PIXELS {
        return Err("invalid or oversized image".to_string());
    }
    if w <= THEME_PREVIEW_CARD_MAX_EDGE && h <= THEME_PREVIEW_CARD_MAX_EDGE && src.len() <= 80 * 1024
    {
        return Ok(None);
    }
    let img = ImageReader::new(Cursor::new(src))
        .with_guessed_format()
        .map_err(|e| format!("decode image: {e}"))?
        .decode()
        .map_err(|e| format!("decode image: {e}"))?;
    let resized = img.resize(
        THEME_PREVIEW_CARD_MAX_EDGE,
        THEME_PREVIEW_CARD_MAX_EDGE,
        FilterType::CatmullRom,
    );
    let mut out = Cursor::new(Vec::new());
    let mut enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, THEME_PREVIEW_CARD_QUALITY);
    enc.encode_image(&resized.to_rgb8())
        .map_err(|e| format!("encode jpeg: {e}"))?;
    Ok(Some(out.into_inner()))
}

pub fn ensure_theme_preview_card(data_dir: &Path, theme_id: &str, preview_rel: &str) {
    if !valid_theme_id(theme_id) || preview_rel.trim().is_empty() {
        return;
    }
    let clean = clean_slash_path(preview_rel);
    if !is_preview_image_path(&clean) {
        return;
    }
    let base = data_dir.join("theme").join(theme_id);
    if let Some(src_path) = safe_join(&base, &clean) {
        if let Ok(meta) = fs::metadata(&src_path) {
            let _ = ensure_theme_preview_card_file(data_dir, theme_id, &clean, &meta);
        }
    }
}

fn ensure_theme_preview_card_file(
    data_dir: &Path,
    theme_id: &str,
    clean_path: &str,
    meta: &fs::Metadata,
) -> Result<Option<PathBuf>, String> {
    let base = data_dir.join("theme").join(theme_id);
    let src_path = safe_join(&base, clean_path).ok_or_else(|| "unsafe path".to_string())?;
    let card_dir = base.join(".lite");
    let card_path = card_dir.join("preview-card.jpg");
    let meta_path = card_dir.join("preview-card.jpg.src");
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let expected = format!("{clean_path}|{}|{mtime}", meta.len());
    if let Ok(existing) = fs::read_to_string(&meta_path) {
        if existing == expected && card_path.is_file() {
            return Ok(Some(card_path));
        }
    }
    let raw = fs::read(&src_path).map_err(|e| e.to_string())?;
    let Some(card) = preview_card_jpeg(&raw)? else {
        return Ok(None);
    };
    fs::create_dir_all(&card_dir).map_err(|e| e.to_string())?;
    fs::write(&card_path, &card).map_err(|e| e.to_string())?;
    fs::write(&meta_path, expected.as_bytes()).map_err(|e| e.to_string())?;
    Ok(Some(card_path))
}

fn make_binary_response(
    status: StatusCode,
    mime: &str,
    bytes: Vec<u8>,
    no_store: bool,
    cache_control: Option<&'static str>,
) -> Response {
    let mut resp = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, mime)
        .body(Body::from(bytes))
        .unwrap();
    if no_store {
        set_no_store_headers(resp.headers_mut());
    } else if let Some(cc) = cache_control {
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static(cc));
    }
    resp
}

pub fn set_no_store_headers(headers: &mut HeaderMap) {
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate"),
    );
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(header::EXPIRES, HeaderValue::from_static("0"));
}

pub fn apply_privileged_page_headers(headers: &mut HeaderMap) {
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, private"),
    );
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(header::EXPIRES, HeaderValue::from_static("0"));
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static("frame-ancestors 'none'"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
}

fn set_theme_static_cache_headers(headers: &mut HeaderMap, path: &str) {
    let lower = path.to_ascii_lowercase();
    let cc = if [".png", ".jpg", ".jpeg", ".webp", ".gif", ".svg", ".ico"]
        .iter()
        .any(|e| lower.ends_with(e))
    {
        "public, max-age=86400"
    } else if [".js", ".css", ".woff", ".woff2"]
        .iter()
        .any(|e| lower.ends_with(e))
    {
        "public, max-age=31536000"
    } else {
        "public, max-age=120"
    };
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cc));
}

fn set_static_cache_headers(headers: &mut HeaderMap, req_path: &str) {
    let base = req_path.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
    if matches!(
        base.as_str(),
        "index.html"
            | "sw.js"
            | "service-worker.js"
            | "registersw.js"
            | "manifest.json"
            | "manifest.webmanifest"
    ) {
        set_no_store_headers(headers);
        return;
    }
    if (req_path.starts_with("/assets/") || req_path.starts_with("/system-assets/assets/"))
        && base.split('.').next().unwrap_or("").contains('-')
    {
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=31536000, immutable"),
        );
    }
}

fn is_javascript_path(req_path: &str, mime: &str) -> bool {
    if mime.to_ascii_lowercase().contains("javascript") {
        return true;
    }
    let lower = req_path.to_ascii_lowercase();
    lower.ends_with(".js") || lower.ends_with(".mjs") || lower.ends_with(".cjs")
}

fn is_private_application_path(req_path: &str) -> bool {
    ["/admin-app", "/admin", "/terminal", "/install", "/manage"]
        .iter()
        .any(|p| req_path == *p || req_path.starts_with(&format!("{p}/")))
}

fn is_admin_application_path(req_path: &str) -> bool {
    req_path == "/admin" || req_path.starts_with("/admin/")
}

fn is_legacy_admin_dashboard_path(req_path: &str) -> bool {
    format!("/{}", clean_slash_path(req_path)) == "/admin/dashboard"
}

fn is_vendored_legacy_admin_app_document(req_path: &str) -> bool {
    let cleaned = format!("/{}", clean_slash_path(req_path));
    if cleaned != "/admin-app" && !cleaned.starts_with("/admin-app/") {
        return false;
    }
    let ext = Path::new(req_path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    ext.is_empty() || ext == "html" || ext == "htm"
}

fn is_root_service_worker_path(req_path: &str) -> bool {
    matches!(
        format!("/{}", clean_slash_path(req_path))
            .to_ascii_lowercase()
            .as_str(),
        "/sw.js" | "/service-worker.js" | "/registersw.js"
    )
}

fn has_non_html_ext(req_path: &str) -> bool {
    let ext = Path::new(req_path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    !ext.is_empty() && ext != "html"
}
