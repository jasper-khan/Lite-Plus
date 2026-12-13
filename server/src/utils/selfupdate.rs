use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use base64::Engine as _;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::utils::{random, version};

pub const DEPLOYMENT_DOCKER: &str = "docker";
pub const DEPLOYMENT_LINUX: &str = "linux";
pub const DEPLOYMENT_WINDOWS: &str = "windows";
pub const DEPLOYMENT_UNKNOWN: &str = "unknown";

const DEFAULT_SERVICE: &str = "lite-plus.service";
const MANAGER_SYSTEMD: &str = "systemd";
const MANAGER_PROCD: &str = "procd";
const UPDATE_ROOT_NAME: &str = ".lite-update";
const LEGACY_UPDATE_ROOT_NAME: &str = ".komari-update";
const LAST_RESULT_NAME: &str = "last-result.json";
const CANDIDATE_NAME: &str = "lite-candidate";
const HELPER_UNIT_PREFIX: &str = "lite-self-update-";
const RELEASE_BASE_URL: &str = "https://github.com/nuomiiiii/Lite-Plus/releases/download";
const MANIFEST_NAME: &str = "lite-update.json";
const MAX_MANIFEST: usize = 2 << 20;
const MAX_BINARY: u64 = 256 << 20;
const DEFAULT_HEALTH_TIMEOUT_NS: i64 = 15 * 60 * 1_000_000_000;
const DEFAULT_STABLE_WINDOW_NS: i64 = 15 * 1_000_000_000;

static PREPARE_MU: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Capability {
    pub deployment: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub distribution: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub distribution_version: String,
    pub supported: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_result: Option<UpdateResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateResult {
    pub job_id: String,
    pub status: String,
    pub target_version: String,
    pub target_hash: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub current_version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub current_hash: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperConfig {
    pub job_id: String,
    pub current_executable: String,
    pub candidate_executable: String,
    pub data_dir: String,
    pub service: String,
    pub health_url: String,
    pub expected_version: String,
    pub expected_hash: String,
    pub previous_version: String,
    pub previous_hash: String,
    pub update_root: String,
    pub backup_root: String,
    pub start_delay: i64,
    pub health_timeout: i64,
    pub stable_window: i64,
}

#[derive(Debug, Deserialize)]
struct Manifest {
    schema: i32,
    version: String,
    version_hash: String,
    assets: Vec<ManifestAsset>,
}

#[derive(Debug, Clone, Deserialize)]
struct ManifestAsset {
    name: String,
    os: String,
    arch: String,
    size: i64,
    sha256: String,
}

#[derive(Debug, Deserialize)]
struct CandidateVersion {
    #[serde(default)]
    version: String,
    #[serde(default)]
    hash: String,
}

fn first_env(keys: &[&str]) -> String {
    for k in keys {
        if let Ok(v) = std::env::var(k) {
            let t = v.trim();
            if !t.is_empty() {
                return t.to_string();
            }
        }
    }
    String::new()
}

pub fn deployment_type() -> &'static str {
    match first_env(&["LITE_DEPLOYMENT", "KOMARI_DEPLOYMENT"])
        .to_ascii_lowercase()
        .as_str()
    {
        DEPLOYMENT_DOCKER => return DEPLOYMENT_DOCKER,
        DEPLOYMENT_LINUX | "binary" => return DEPLOYMENT_LINUX,
        DEPLOYMENT_WINDOWS => return DEPLOYMENT_WINDOWS,
        _ => {}
    }
    if Path::new("/.dockerenv").exists() {
        return DEPLOYMENT_DOCKER;
    }
    if cfg!(target_os = "linux") {
        DEPLOYMENT_LINUX
    } else if cfg!(target_os = "windows") {
        DEPLOYMENT_WINDOWS
    } else {
        DEPLOYMENT_UNKNOWN
    }
}

pub fn detect_capability() -> Capability {
    let dep = deployment_type();
    let (dist, dist_ver) = linux_distribution();
    let mut cap = Capability {
        deployment: dep.to_string(),
        distribution: dist,
        distribution_version: dist_ver,
        ..Default::default()
    };

    if dep != DEPLOYMENT_LINUX || !cfg!(target_os = "linux") {
        cap.reason = "not_managed_linux".to_string();
        return cap;
    }

    let uid_out = Command::new("id").arg("-u").output();
    let is_root = uid_out
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim() == "0")
        .unwrap_or(false);
    if !is_root {
        cap.reason = "root_required".to_string();
        return cap;
    }

    let mgr = detect_service_manager();
    match mgr {
        MANAGER_SYSTEMD => {
            if !has_binary("systemctl") {
                cap.reason = "systemd_unavailable".to_string();
                return cap;
            }
            if !has_binary("systemd-run") {
                cap.reason = "systemd_run_unavailable".to_string();
                return cap;
            }
        }
        MANAGER_PROCD => {
            let init_script = format!("/etc/init.d/{}", service_base_name(&service_name()));
            if !Path::new(&init_script).exists() {
                cap.reason = "procd_init_unavailable".to_string();
                return cap;
            }
            if !has_detached_helper_launcher() {
                cap.reason = "helper_launcher_unavailable".to_string();
                return cap;
            }
        }
        _ => {
            cap.reason = "systemd_unavailable".to_string();
            return cap;
        }
    }

    let svc = service_name();
    cap.service = svc.clone();
    let main_pid = service_main_pid(&svc);
    if main_pid.is_empty() || main_pid != std::process::id().to_string() {
        cap.reason = "service_mismatch".to_string();
        return cap;
    }

    let Ok((executable, data_dir)) = managed_paths() else {
        cap.reason = "unsupported_layout".to_string();
        return cap;
    };
    if !executable.is_file() {
        cap.reason = "executable_unavailable".to_string();
        return cap;
    }
    if let Ok(meta) = std::fs::symlink_metadata(&data_dir) {
        if !meta.is_dir() || meta.file_type().is_symlink() {
            cap.reason = "data_directory_unavailable".to_string();
            return cap;
        }
    } else {
        cap.reason = "data_directory_unavailable".to_string();
        return cap;
    }
    if is_mount_point(&data_dir) {
        cap.reason = "data_directory_is_mount".to_string();
        return cap;
    }

    cap.supported = true;
    if let Some(exec_dir) = executable.parent() {
        cap.last_result = read_last_result(exec_dir);
    }
    cap
}

pub fn path_within_data(raw_path: &str, data_dir: &Path, working_dir: &Path) -> bool {
    let mut p = raw_path.trim().to_string();
    if p.is_empty() {
        p = "./data/metrics.db".to_string();
    }
    if p.to_ascii_lowercase().starts_with("file:") {
        p = p[5..].to_string();
        if let Some(idx) = p.find('?') {
            p.truncate(idx);
        }
    }
    let path = PathBuf::from(&p);
    let joined = if path.is_absolute() {
        path
    } else {
        working_dir.join(path)
    };
    path_within(&joined, data_dir)
}

fn path_within(path: &Path, parent: &Path) -> bool {
    let abs_path = clean_abs(path);
    let abs_parent = clean_abs(parent);
    abs_path != abs_parent && abs_path.starts_with(&abs_parent)
}

fn clean_abs(p: &Path) -> PathBuf {
    let base = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(p)
    };
    let mut out = PathBuf::new();
    for comp in base.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

pub fn configured_database_within(db_path: &Path, data_dir: &Path, working_dir: &Path) -> bool {
    let raw = db_path.to_string_lossy();
    if raw.trim().is_empty() {
        return true;
    }
    path_within_data(&raw, data_dir, working_dir)
}

pub async fn prepare_and_launch(
    target_version: &str,
    version_hash: &str,
) -> Result<UpdateResult, String> {
    prepare_and_launch_with_context(target_version, version_hash, None, None).await
}

pub async fn prepare_and_launch_with_context(
    target_version: &str,
    version_hash: &str,
    active_listen: Option<&str>,
    configured_db: Option<&Path>,
) -> Result<UpdateResult, String> {
    let _guard = PREPARE_MU.lock().await;
    let ver = target_version.trim();
    let hash = version_hash.trim();
    if !is_valid_version(ver) || !is_valid_hash(hash) {
        return Err("invalid update version or build identifier".to_string());
    }
    let capability = detect_capability();
    if !capability.supported {
        return Err(format!("self update is unavailable: {}", capability.reason));
    }
    let (executable, data_dir) = managed_paths()?;
    if let Some(db_path) = configured_db {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        if !configured_database_within(db_path, &data_dir, &cwd) {
            return Err("self update is unavailable: unsupported_layout".to_string());
        }
    }
    let exec_dir = executable
        .parent()
        .ok_or_else(|| "cannot resolve executable directory".to_string())?;
    if let Some(prev) = read_last_result(exec_dir) {
        if is_update_in_progress(&prev.status) {
            let age = (Utc::now() - prev.updated_at).max(ChronoDuration::zero());
            let still_active = if prev.status == "scheduled" {
                age < ChronoDuration::minutes(2)
            } else {
                age < ChronoDuration::minutes(20)
            };
            if still_active {
                if prev.target_version == ver && prev.target_hash.eq_ignore_ascii_case(hash) {
                    return Ok(prev);
                }
                return Err("another self-update transaction is already running".to_string());
            }
        }
    }

    let health_url = local_health_url_for(active_listen)?;
    let job_id = hex::encode(random::random_bytes(6));
    let update_root = exec_dir.join(UPDATE_ROOT_NAME);
    let job_root = update_root.join("jobs").join(&job_id);
    std::fs::create_dir_all(&job_root).map_err(|e| e.to_string())?;

    let candidate = job_root.join(CANDIDATE_NAME);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(300))
        .build()
        .map_err(|e| e.to_string())?;

    let manifest_url = format!("{RELEASE_BASE_URL}/{ver}/{MANIFEST_NAME}");
    let mut m_resp = client
        .get(&manifest_url)
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| format!("fetch update manifest: {e}"))?;
    if !m_resp.status().is_success() {
        return Err(format!("update manifest returned HTTP {}", m_resp.status()));
    }
    let m_bytes = read_bounded_response(&mut m_resp, MAX_MANIFEST, "update manifest is too large")
        .await?;
    let manifest: Manifest =
        serde_json::from_slice(&m_bytes).map_err(|e| format!("invalid update manifest: {e}"))?;
    let asset = validate_manifest(&manifest, ver, hash)?;

    let asset_url = format!("{RELEASE_BASE_URL}/{ver}/{}", asset.name);
    download_asset(&client, &asset_url, &candidate, &asset).await?;
    verify_candidate(&candidate, ver, hash)?;

    let backup_root = exec_dir.join("backup").join(format!(
        "self-update-{}-{}",
        Utc::now().format("%Y%m%d-%H%M%S"),
        job_id
    ));
    let helper_cfg = HelperConfig {
        job_id: job_id.clone(),
        current_executable: executable.to_string_lossy().to_string(),
        candidate_executable: candidate.to_string_lossy().to_string(),
        data_dir: data_dir.to_string_lossy().to_string(),
        service: capability.service.clone(),
        health_url,
        expected_version: ver.to_string(),
        expected_hash: hash.to_string(),
        previous_version: version::CURRENT_VERSION.to_string(),
        previous_hash: version::VERSION_HASH.to_string(),
        update_root: update_root.to_string_lossy().to_string(),
        backup_root: backup_root.to_string_lossy().to_string(),
        start_delay: 3_000_000_000,
        health_timeout: DEFAULT_HEALTH_TIMEOUT_NS,
        stable_window: DEFAULT_STABLE_WINDOW_NS,
    };
    let config_path = job_root.join("helper.json");
    atomic_write_json(&config_path, &helper_cfg)?;

    let mut result = UpdateResult {
        job_id: job_id.clone(),
        status: "scheduled".to_string(),
        target_version: ver.to_string(),
        target_hash: hash.to_string(),
        current_version: String::new(),
        current_hash: String::new(),
        message: String::new(),
        updated_at: Utc::now(),
    };
    atomic_write_json(&update_root.join(LAST_RESULT_NAME), &result)?;

    if let Err(e) = launch_helper(&job_id, &candidate, &config_path) {
        result.status = "failed".to_string();
        result.message = e.clone();
        result.updated_at = Utc::now();
        let _ = atomic_write_json(&update_root.join(LAST_RESULT_NAME), &result);
        return Err(format!("failed to schedule update helper: {e}"));
    }
    Ok(result)
}

pub fn validate_helper_config(cfg: &mut HelperConfig) -> Result<(), String> {
    if cfg.job_id.is_empty()
        || !is_valid_version(&cfg.expected_version)
        || !is_valid_hash(&cfg.expected_hash)
    {
        return Err("invalid helper configuration".to_string());
    }
    let exec_dir = Path::new(&cfg.current_executable)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| "unsafe data directory in helper configuration".to_string())?;
    let data_path = Path::new(&cfg.data_dir);
    if !path_within(data_path, exec_dir)
        || data_path.file_name().and_then(|s| s.to_str()) != Some("data")
    {
        return Err("unsafe data directory in helper configuration".to_string());
    }
    if !path_within(Path::new(&cfg.candidate_executable), Path::new(&cfg.update_root))
        || !path_within(Path::new(&cfg.backup_root), exec_dir)
    {
        return Err("unsafe update path in helper configuration".to_string());
    }
    if cfg.health_timeout <= 0 {
        cfg.health_timeout = DEFAULT_HEALTH_TIMEOUT_NS;
    }
    if cfg.stable_window <= 0 {
        cfg.stable_window = DEFAULT_STABLE_WINDOW_NS;
    }
    parse_loopback_health_url(&cfg.health_url, "http")
        .map_err(|e| format!("invalid health URL: {e}"))?;
    Ok(())
}

pub fn parse_loopback_health_url(raw_url: &str, expected_scheme: &str) -> Result<url::Url, String> {
    let parsed = url::Url::parse(raw_url).map_err(|e| e.to_string())?;
    if parsed.scheme() != expected_scheme
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || parsed.path() != "/api/version"
    {
        return Err("health check URL must use the approved scheme and /api/version path".to_string());
    }
    let host = parsed
        .host_str()
        .unwrap_or("")
        .trim_matches(&['[', ']'][..]);
    if host != "127.0.0.1" && host != "::1" {
        return Err("health check URL must target 127.0.0.1 or ::1".to_string());
    }
    if parsed.port_or_known_default().is_none() {
        return Err("health check URL must specify a valid port".to_string());
    }
    Ok(parsed)
}

pub fn run_helper(config_path: &str) -> Result<(), String> {
    if !cfg!(target_os = "linux") {
        return Err("the self-update helper is only available on Linux".to_string());
    }
    let content = std::fs::read(config_path).map_err(|e| e.to_string())?;
    let mut cfg: HelperConfig = serde_json::from_slice(&content).map_err(|e| e.to_string())?;
    validate_helper_config(&mut cfg)?;
    if cfg.start_delay > 0 {
        std::thread::sleep(Duration::from_nanos(cfg.start_delay as u64));
    }
    run_helper_transaction(
        cfg,
        Some(Path::new(config_path)),
        run_service_command,
        wait_for_healthy_sync,
    )
}

pub fn run_helper_transaction<S, H>(
    mut cfg: HelperConfig,
    config_path: Option<&Path>,
    mut systemctl: S,
    mut wait_healthy: H,
) -> Result<(), String>
where
    S: FnMut(&str, &str) -> Result<(), String>,
    H: FnMut(&str, &str, &str, Duration, Duration) -> Result<(), String>,
{
    validate_helper_config(&mut cfg)?;
    let exec_dir = Path::new(&cfg.current_executable)
        .parent()
        .unwrap_or_else(|| Path::new("."));
    let result_path = Path::new(&cfg.update_root).join(LAST_RESULT_NAME);
    let backup_root = Path::new(&cfg.backup_root);
    let backup_data = backup_root.join("data");
    let backup_exec = backup_root.join("Lite");

    let mut result = UpdateResult {
        job_id: cfg.job_id.clone(),
        status: "running".to_string(),
        target_version: cfg.expected_version.clone(),
        target_hash: cfg.expected_hash.clone(),
        current_version: String::new(),
        current_hash: String::new(),
        message: String::new(),
        updated_at: Utc::now(),
    };
    if let Some(prev) = read_last_result(exec_dir) {
        if prev.job_id == cfg.job_id {
            result = prev;
        }
    }
    if matches!(
        result.status.as_str(),
        "succeeded" | "rolled_back" | "failed" | "rollback_failed"
    ) {
        cleanup_after_helper(&cfg, config_path);
        return Ok(());
    }
    if result.status == "rolling_back" {
        finish_helper_rollback(
            &cfg,
            &result_path,
            result,
            &backup_exec,
            &backup_data,
            &mut systemctl,
            &mut wait_healthy,
        );
        cleanup_after_helper(&cfg, config_path);
        return Ok(());
    }

    if !matches!(
        result.status.as_str(),
        "stopped" | "backup_complete" | "binary_replaced"
    ) {
        result.status = "running".to_string();
        result.updated_at = Utc::now();
        let _ = atomic_write_json(&result_path, &result);
        if let Err(e) = systemctl("stop", &cfg.service) {
            result.status = "failed".to_string();
            result.message = format!("stop service: {e}");
            result.updated_at = Utc::now();
            let _ = atomic_write_json(&result_path, &result);
            cleanup_after_helper(&cfg, config_path);
            return Ok(());
        }
        result.status = "stopped".to_string();
        result.updated_at = Utc::now();
        let _ = atomic_write_json(&result_path, &result);
    }

    if result.status == "stopped" {
        let backup_res = std::fs::create_dir_all(backup_root)
            .map_err(|e| format!("create rollback directory: {e}"))
            .and_then(|_| {
                copy_dir_atomic(Path::new(&cfg.data_dir), &backup_data)
                    .map_err(|e| format!("create cold data snapshot: {e}"))
            })
            .and_then(|_| {
                copy_exec_atomic(Path::new(&cfg.current_executable), &backup_exec)
                    .map_err(|e| format!("backup current executable: {e}"))
            });
        if let Err(e) = backup_res {
            let _ = systemctl("start", &cfg.service);
            result.status = "failed".to_string();
            result.message = e;
            result.updated_at = Utc::now();
            let _ = atomic_write_json(&result_path, &result);
            cleanup_after_helper(&cfg, config_path);
            return Ok(());
        }
        result.status = "backup_complete".to_string();
        result.updated_at = Utc::now();
        let _ = atomic_write_json(&result_path, &result);
    }

    if result.status == "backup_complete" {
        if let Err(e) = copy_exec_atomic(
            Path::new(&cfg.candidate_executable),
            Path::new(&cfg.current_executable),
        ) {
            let _ = systemctl("start", &cfg.service);
            result.status = "failed".to_string();
            result.message = format!("replace executable: {e}");
            result.updated_at = Utc::now();
            let _ = atomic_write_json(&result_path, &result);
            cleanup_after_helper(&cfg, config_path);
            return Ok(());
        }
        result.status = "binary_replaced".to_string();
        result.updated_at = Utc::now();
        let _ = atomic_write_json(&result_path, &result);
    }

    let start_res = systemctl("start", &cfg.service)
        .map_err(|e| format!("start updated service: {e}"))
        .and_then(|_| {
            wait_healthy(
                &cfg.health_url,
                &cfg.expected_version,
                &cfg.expected_hash,
                Duration::from_nanos(cfg.health_timeout as u64),
                Duration::from_nanos(cfg.stable_window as u64),
            )
            .map_err(|e| format!("updated service health check: {e}"))
        });

    match start_res {
        Ok(()) => {
            result.status = "succeeded".to_string();
            result.current_version = cfg.expected_version.clone();
            result.current_hash = cfg.expected_hash.clone();
            result.message.clear();
            result.updated_at = Utc::now();
            let _ = atomic_write_json(&result_path, &result);
        }
        Err(e) => {
            result.status = "rolling_back".to_string();
            result.message = e;
            result.updated_at = Utc::now();
            let _ = atomic_write_json(&result_path, &result);
            finish_helper_rollback(
                &cfg,
                &result_path,
                result,
                &backup_exec,
                &backup_data,
                &mut systemctl,
                &mut wait_healthy,
            );
        }
    }

    cleanup_after_helper(&cfg, config_path);
    Ok(())
}

fn finish_helper_rollback<S, H>(
    cfg: &HelperConfig,
    result_path: &Path,
    mut result: UpdateResult,
    backup_exec: &Path,
    backup_data: &Path,
    systemctl: &mut S,
    wait_healthy: &mut H,
) where
    S: FnMut(&str, &str) -> Result<(), String>,
    H: FnMut(&str, &str, &str, Duration, Duration) -> Result<(), String>,
{
    let rb_res = (|| -> Result<(), String> {
        let _ = systemctl("stop", &cfg.service);
        copy_exec_atomic(backup_exec, Path::new(&cfg.current_executable))
            .map_err(|e| format!("restore executable: {e}"))?;

        let data_dir = Path::new(&cfg.data_dir);
        if backup_data.exists() {
            let mut failed_data = Path::new(&cfg.backup_root).join("failed-data");
            if failed_data.exists() {
                failed_data = Path::new(&cfg.backup_root)
                    .join(format!("failed-data-{}", Utc::now().format("%H%M%S")));
            }
            if data_dir.exists() {
                std::fs::rename(data_dir, &failed_data)
                    .map_err(|e| format!("preserve failed data: {e}"))?;
            }
            if let Err(e) = std::fs::rename(backup_data, data_dir) {
                if failed_data.exists() {
                    let _ = std::fs::rename(&failed_data, data_dir);
                }
                return Err(format!("restore data snapshot: {e}"));
            }
        } else if !data_dir.exists() {
            return Err("both the rollback snapshot and data directory are unavailable".to_string());
        }

        systemctl("start", &cfg.service).map_err(|e| format!("restart previous service: {e}"))?;
        wait_healthy(
            &cfg.health_url,
            &cfg.previous_version,
            &cfg.previous_hash,
            Duration::from_nanos(cfg.health_timeout as u64),
            Duration::from_secs(3),
        )
        .map_err(|e| format!("previous service health check: {e}"))?;
        Ok(())
    })();

    match rb_res {
        Ok(()) => {
            result.status = "rolled_back".to_string();
            result.current_version = cfg.previous_version.clone();
            result.current_hash = cfg.previous_hash.clone();
        }
        Err(re) => {
            let start_err = systemctl("start", &cfg.service).err();
            result.status = "rollback_failed".to_string();
            result.message = rollback_failure_message(&result.message, &re, start_err.as_deref());
        }
    }
    result.updated_at = Utc::now();
    let _ = atomic_write_json(result_path, &result);
}

fn rollback_failure_message(previous: &str, rollback_err: &str, start_err: Option<&str>) -> String {
    let mut base = previous.trim();
    if let Some(idx) = base.to_ascii_lowercase().find("rollback failed:") {
        base = base[..idx].trim().trim_end_matches(';').trim();
    }
    let mut detail = format!("rollback failed: {rollback_err}");
    if let Some(se) = start_err {
        detail.push_str(&format!("; unable to ensure service is running: {se}"));
    }
    if base.is_empty() {
        detail
    } else {
        format!("{base}; {detail}")
    }
}

fn cleanup_after_helper(cfg: &HelperConfig, config_path: Option<&Path>) {
    if let Some(p) = config_path {
        if let Some(job_dir) = p.parent() {
            let _ = std::fs::remove_dir_all(job_dir);
        }
    }
    let backup_root = Path::new(&cfg.backup_root);
    if rollback_snapshot_complete(backup_root) {
        if let Some(parent) = backup_root.parent() {
            prune_rollback_snapshots(parent, backup_root, 1);
        }
    }
}

fn rollback_snapshot_complete(root: &Path) -> bool {
    let exec_ok = std::fs::metadata(root.join("Lite"))
        .map(|m| m.is_file() && m.len() > 0)
        .unwrap_or(false);
    let data_ok = std::fs::metadata(root.join("data"))
        .map(|m| m.is_dir())
        .unwrap_or(false);
    exec_ok && data_ok
}

fn prune_rollback_snapshots(parent: &Path, keep: &Path, limit: usize) {
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    let clean_keep = clean_abs(keep);
    let mut snapshots: Vec<(PathBuf, SystemTime)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !name_str.starts_with("self-update-") {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        let path = entry.path();
        if clean_abs(&path) == clean_keep {
            continue;
        }
        let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        snapshots.push((path, mtime));
    }
    snapshots.sort_by(|a, b| b.1.cmp(&a.1));
    let start_idx = limit.saturating_sub(1);
    for (path, _) in snapshots.into_iter().skip(start_idx) {
        let _ = std::fs::remove_dir_all(path);
    }
}

/// Verifies peer TLS certificate chains against trusted roots while permitting loopback
/// hostname mismatch (matching Go `helper.go:newLoopbackHealthClient`).
#[derive(Debug)]
struct LoopbackChainVerifier {
    inner: Arc<WebPkiServerVerifier>,
}

impl ServerCertVerifier for LoopbackChainVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match self
            .inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
        {
            Ok(ok) => Ok(ok),
            Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) => Ok(ServerCertVerified::assertion()),
            Err(e) => Err(e),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

fn load_system_root_store() -> RootCertStore {
    let mut store = RootCertStore::empty();
    let candidate_paths = [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/ssl/cert.pem",
    ];
    for p in candidate_paths {
        if let Ok(pem) = std::fs::read_to_string(p) {
            for der in parse_pem_certs(&pem) {
                let _ = store.add(der);
            }
            if !store.is_empty() {
                break;
            }
        }
    }
    store
}

fn parse_pem_certs(pem: &str) -> Vec<CertificateDer<'static>> {
    let mut out = Vec::new();
    let mut in_block = false;
    let mut b64 = String::new();
    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            in_block = true;
            b64.clear();
        } else if trimmed == "-----END CERTIFICATE-----" {
            if in_block {
                if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(&b64) {
                    out.push(CertificateDer::from(der));
                }
            }
            in_block = false;
            b64.clear();
        } else if in_block {
            b64.push_str(trimmed);
        }
    }
    out
}

pub fn build_loopback_health_client(
    health_url: &str,
    extra_roots_pem: Option<&str>,
) -> Result<reqwest::Client, String> {
    let initial = parse_loopback_health_url(health_url, "http")?;
    let initial_str = initial.to_string();

    let mut roots = load_system_root_store();
    if let Some(pem) = extra_roots_pem {
        for der in parse_pem_certs(pem) {
            let _ = roots.add(der);
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() != 1 || attempt.previous()[0].as_str() != initial_str {
                return attempt.error("health check allows exactly one HTTP-to-HTTPS redirect");
            }
            match parse_loopback_health_url(attempt.url().as_str(), "https") {
                Ok(_) => attempt.follow(),
                Err(e) => attempt.error(e),
            }
        }));

    if !roots.is_empty() {
        let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .map_err(|e| format!("build loopback TLS verifier: {e}"))?;
        let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("build loopback TLS config: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(LoopbackChainVerifier { inner }))
            .with_no_client_auth();
        builder = builder.use_preconfigured_tls(tls_cfg);
    }

    builder.build().map_err(|e| e.to_string())
}

fn wait_for_healthy_sync(
    health_url: &str,
    expected_version: &str,
    expected_hash: &str,
    timeout: Duration,
    stable_window: Duration,
) -> Result<(), String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(async {
        let client = build_loopback_health_client(health_url, None)?;
        let deadline = tokio::time::Instant::now() + timeout;
        let mut stable_since: Option<tokio::time::Instant> = None;
        let mut last_err: Option<String> = None;
        while tokio::time::Instant::now() < deadline {
            let mut matched = false;
            match client.get(health_url).send().await {
                Ok(mut resp) => {
                    if resp.status().is_success() {
                        if let Ok(body) =
                            read_bounded_response(&mut resp, 1 << 20, "health response too large")
                                .await
                        {
                            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) {
                                let data = v.get("data").unwrap_or(&v);
                                let ver = data.get("version").and_then(|x| x.as_str()).unwrap_or("");
                                let hash = data.get("hash").and_then(|x| x.as_str()).unwrap_or("");
                                matched = ver == expected_version && hash == expected_hash;
                            }
                        }
                    }
                }
                Err(e) => {
                    last_err = Some(e.to_string());
                }
            }
            if matched {
                let start = *stable_since.get_or_insert_with(tokio::time::Instant::now);
                if start.elapsed() >= stable_window {
                    return Ok(());
                }
            } else {
                stable_since = None;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        if let Some(e) = last_err {
            Err(format!("health check timed out: {e}"))
        } else {
            Err("health check timed out".to_string())
        }
    })
}

fn run_service_command(action: &str, service: &str) -> Result<(), String> {
    let out = if detect_service_manager() == MANAGER_PROCD {
        let script = format!("/etc/init.d/{}", service_base_name(service));
        Command::new(&script).arg(action).output()
    } else {
        Command::new("systemctl").args([action, service]).output()
    }
    .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

fn launch_helper(job_id: &str, candidate: &Path, config_path: &Path) -> Result<(), String> {
    let cand = candidate.to_string_lossy().to_string();
    let cfg = config_path.to_string_lossy().to_string();
    let out = if detect_service_manager() == MANAGER_PROCD {
        if has_binary("start-stop-daemon") {
            Command::new("start-stop-daemon")
                .args(["-S", "-b", "-x", &cand, "--", "_self-update-helper", &cfg])
                .output()
        } else {
            Command::new("sh")
                .args([
                    "-c",
                    r#"nohup "$1" _self-update-helper "$2" >/dev/null 2>&1 </dev/null &"#,
                    "lite-self-update",
                    &cand,
                    &cfg,
                ])
                .output()
        }
    } else {
        Command::new("systemd-run")
            .args([
                &format!("--unit={HELPER_UNIT_PREFIX}{job_id}"),
                "--no-block",
                &cand,
                "_self-update-helper",
                &cfg,
            ])
            .output()
    }
    .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

fn validate_manifest(m: &Manifest, ver: &str, hash: &str) -> Result<ManifestAsset, String> {
    if m.schema != 1 {
        return Err(format!("unsupported update manifest schema {}", m.schema));
    }
    if m.version != ver || m.version_hash != hash {
        return Err("release metadata does not match the requested update".to_string());
    }
    let go_os = if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "darwin"
    };
    let go_arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    let expected_name = format!("Lite-{go_os}-{go_arch}");
    let asset = m
        .assets
        .iter()
        .find(|a| a.name == expected_name && a.os == go_os && a.arch == go_arch)
        .cloned()
        .ok_or_else(|| format!("release does not contain {expected_name}"))?;
    if asset.size <= 0 || asset.size as u64 > MAX_BINARY {
        return Err("invalid update asset size".to_string());
    }
    if asset.sha256.len() != 64 || hex::decode(&asset.sha256).is_err() {
        return Err("invalid update asset checksum".to_string());
    }
    Ok(asset)
}

async fn read_bounded_response(
    resp: &mut reqwest::Response,
    max_bytes: usize,
    too_large_msg: &str,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(too_large_msg.to_string());
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

async fn download_asset(
    client: &reqwest::Client,
    url: &str,
    dest: &Path,
    asset: &ManifestAsset,
) -> Result<(), String> {
    let mut resp = client.get(url).send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("update asset returned HTTP {}", resp.status()));
    }
    let expected_size = asset.size as u64;
    let hard_limit = expected_size.min(MAX_BINARY);
    let tmp = dest.with_extension("download");
    let mut file = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut written: u64 = 0;

    let stream_res = async {
        while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
            let next_len = written.saturating_add(chunk.len() as u64);
            if next_len > hard_limit {
                return Err("update asset size does not match the manifest".to_string());
            }
            file.write_all(&chunk).map_err(|e| e.to_string())?;
            hasher.update(&chunk);
            written = next_len;
        }
        file.sync_all().map_err(|e| e.to_string())?;
        Ok(())
    }
    .await;

    drop(file);
    if let Err(e) = stream_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if written != expected_size {
        let _ = std::fs::remove_file(&tmp);
        return Err("update asset size does not match the manifest".to_string());
    }
    let sum = hex::encode(hasher.finalize());
    if !sum.eq_ignore_ascii_case(&asset.sha256) {
        let _ = std::fs::remove_file(&tmp);
        return Err("update asset checksum verification failed".to_string());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755));
    }
    if cfg!(windows) && dest.exists() {
        let _ = std::fs::remove_file(dest);
    }
    std::fs::rename(&tmp, dest).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e.to_string()
    })
}

fn verify_candidate(path: &Path, ver: &str, hash: &str) -> Result<(), String> {
    let out = Command::new(path)
        .args(["version", "--json"])
        .output()
        .map_err(|e| format!("candidate version probe failed: {e}"))?;
    if !out.status.success() {
        return Err("candidate version probe failed".to_string());
    }
    let meta: CandidateVersion = serde_json::from_slice(&out.stdout)
        .map_err(|e| format!("candidate returned invalid version metadata: {e}"))?;
    if meta.version != ver || meta.hash != hash {
        return Err("candidate version metadata does not match the release manifest".to_string());
    }
    Ok(())
}

fn is_valid_version(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

fn is_valid_hash(h: &str) -> bool {
    h.len() == 7 && h.chars().all(|c| c.is_ascii_alphanumeric())
}

fn is_update_in_progress(status: &str) -> bool {
    matches!(
        status,
        "scheduled" | "running" | "stopped" | "backup_complete" | "binary_replaced" | "rolling_back"
    )
}

fn read_last_result(exec_dir: &Path) -> Option<UpdateResult> {
    for name in [UPDATE_ROOT_NAME, LEGACY_UPDATE_ROOT_NAME] {
        let p = exec_dir.join(name).join(LAST_RESULT_NAME);
        let Ok(bytes) = std::fs::read(p) else {
            continue;
        };
        let Ok(res) = serde_json::from_slice::<UpdateResult>(&bytes) else {
            continue;
        };
        if Utc::now() - res.updated_at > ChronoDuration::days(7) {
            return None;
        }
        return Some(res);
    }
    None
}

fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let data = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data).map_err(|e| e.to_string())?;
    if cfg!(windows) {
        let _ = std::fs::remove_file(path);
    }
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}

fn copy_exec_atomic(src: &Path, dest: &Path) -> Result<(), String> {
    let tmp = dest.with_extension("tmp");
    std::fs::copy(src, &tmp).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755));
    }
    if cfg!(windows) && dest.exists() {
        let _ = std::fs::remove_file(dest);
    }
    std::fs::rename(&tmp, dest).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e.to_string()
    })
}

fn copy_dir_atomic(src: &Path, dst: &Path) -> Result<(), String> {
    let tmp = PathBuf::from(format!("{}.tmp", dst.to_string_lossy()));
    let _ = std::fs::remove_dir_all(&tmp);
    if let Err(e) = copy_dir_recursive(src, &tmp) {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(e);
    }
    let _ = std::fs::remove_dir_all(dst);
    std::fs::rename(&tmp, dst).map_err(|e| {
        let _ = std::fs::remove_dir_all(&tmp);
        e.to_string()
    })
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    for entry in std::fs::read_dir(src).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let ft = entry.file_type().map_err(|e| e.to_string())?;
        let to = dst.join(entry.file_name());
        if ft.is_dir() {
            copy_dir_recursive(&entry.path(), &to)?;
        } else if ft.is_file() {
            std::fs::copy(entry.path(), &to).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn linux_distribution() -> (String, String) {
    let Ok(content) = std::fs::read_to_string("/etc/os-release") else {
        return (String::new(), String::new());
    };
    let mut id = String::new();
    let mut ver = String::new();
    for line in content.lines() {
        if let Some((k, v)) = line.split_once('=') {
            let val = v.trim().trim_matches(&['"', '\''][..]).to_string();
            if k == "ID" {
                id = val;
            } else if k == "VERSION_ID" {
                ver = val;
            }
        }
    }
    (id, ver)
}

fn detect_service_manager() -> &'static str {
    match first_env(&["LITE_SERVICE_MANAGER"])
        .to_ascii_lowercase()
        .as_str()
    {
        MANAGER_PROCD => return MANAGER_PROCD,
        MANAGER_SYSTEMD => return MANAGER_SYSTEMD,
        _ => {}
    }
    if Path::new("/run/systemd/system").exists() {
        return MANAGER_SYSTEMD;
    }
    if Path::new("/etc/openwrt_release").exists() || Path::new("/etc/openwrt_version").exists() {
        return MANAGER_PROCD;
    }
    if has_binary("procd") {
        return MANAGER_PROCD;
    }
    if has_binary("systemctl") {
        return MANAGER_SYSTEMD;
    }
    ""
}

fn service_base_name(name: &str) -> &str {
    name.trim().strip_suffix(".service").unwrap_or(name.trim())
}

fn service_name() -> String {
    let explicit = first_env(&["LITE_SERVICE_NAME", "KOMARI_SERVICE_NAME"]);
    if !explicit.is_empty() {
        return explicit;
    }
    let pid = std::process::id().to_string();
    for candidate in [DEFAULT_SERVICE, "lite.service", "komari.service"] {
        if service_main_pid(candidate) == pid {
            return candidate.to_string();
        }
    }
    DEFAULT_SERVICE.to_string()
}

fn service_main_pid(name: &str) -> String {
    if detect_service_manager() == MANAGER_PROCD {
        let base = service_base_name(name);
        for p in [
            format!("/var/run/{base}.pid"),
            format!("/tmp/run/{base}.pid"),
        ] {
            if let Ok(s) = std::fs::read_to_string(p) {
                let t = s.trim();
                if !t.is_empty() {
                    return t.to_string();
                }
            }
        }
        return String::new();
    }
    let unit = if name.ends_with(".service") {
        name.to_string()
    } else {
        format!("{name}.service")
    };
    Command::new("systemctl")
        .args(["show", &unit, "--property=MainPID"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| {
            s.trim()
                .strip_prefix("MainPID=")
                .unwrap_or("")
                .trim()
                .to_string()
        })
        .unwrap_or_default()
}

fn managed_paths() -> Result<(PathBuf, PathBuf), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe = std::fs::canonicalize(&exe).unwrap_or(exe);
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let data_dir = cwd.join("data");
    if !path_within(&data_dir, &cwd) || data_dir == cwd {
        return Err("invalid data directory".to_string());
    }
    Ok((exe, data_dir))
}

fn is_mount_point(path: &Path) -> bool {
    let Ok(content) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return false;
    };
    let clean = clean_abs(path);
    let clean_str = clean.to_string_lossy();
    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() > 4 && parts[4].replace("\\040", " ") == clean_str {
            return true;
        }
    }
    false
}

fn has_binary(name: &str) -> bool {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.join(name).is_file() {
                return true;
            }
        }
    }
    false
}

fn has_detached_helper_launcher() -> bool {
    ["start-stop-daemon", "setsid", "nohup", "sh"]
        .iter()
        .any(|n| has_binary(n))
}

pub fn local_health_url_for(active_listen: Option<&str>) -> Result<String, String> {
    let listen = active_listen
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| {
            let e = first_env(&["LITE_LISTEN"]);
            if e.is_empty() {
                "0.0.0.0:28777".to_string()
            } else {
                e
            }
        });
    let (host, port) = listen
        .rsplit_once(':')
        .ok_or_else(|| format!("unsupported listen address {listen:?}"))?;
    let port_num: u16 = port
        .trim()
        .parse()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| format!("unsupported listen address {listen:?}"))?;
    let trimmed_host = host.trim();
    let unbracketed = trimmed_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed_host);
    let h = match unbracketed {
        "" | "0.0.0.0" | "*" => "127.0.0.1".to_string(),
        "::" => "[::1]".to_string(),
        "localhost" => "127.0.0.1".to_string(),
        other => match other.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(v4)) if v4.is_loopback() => v4.to_string(),
            Ok(std::net::IpAddr::V6(v6)) if v6.is_loopback() => format!("[{v6}]"),
            _ => {
                return Err(format!(
                    "listen address {listen:?} cannot be reached through an approved loopback health check"
                ));
            }
        },
    };
    let _ = SystemTime::now();
    Ok(format!("http://{h}:{port_num}/api/version"))
}

#[allow(dead_code)]
fn local_health_url() -> Result<String, String> {
    local_health_url_for(None)
}
