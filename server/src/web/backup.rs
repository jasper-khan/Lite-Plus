use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{header, StatusCode};
use axum::response::Response;
use chrono::Utc;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::database::accounts::AccountService;
use crate::utils::{instancekey, log, random, secretcrypt};
use crate::web::auth::respond_error;
use crate::web::state::AppState;

pub const MAX_ARCHIVE_SIZE: u64 = 4 << 30;
const MAX_ARCHIVE_ENTRIES: usize = 100_000;
pub const MARKUP_NAME: &str = "lite-backup-markup";

const RESTORE_PENDING_MARKER: &str = ".lite-restore-pending.json";
const RESTORE_COMMITTED_MARKER: &str = ".lite-restore-committed";

const BACKUP_PERSISTENT_PATHS: &[&str] = &[
    "favicon.ico",
    "font.ttf",
    "secret.key",
    "theme",
    "avatars",
];

const CONFIG_ONLY_EMPTY_TABLES: &[&str] = &[
    "clipboards",
    "sessions",
    "task_results",
    "tasks",
    "logs",
    "traffic_daily_ledgers",
    "traffic_calibration_adjustments",
    "traffic_cycle_first_days",
    "return_route_events",
    "return_route_statuses",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupScope {
    Full,
    Config,
}

impl BackupScope {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "full" => Ok(Self::Full),
            "config" => Ok(Self::Config),
            other => Err(format!("unsupported backup scope {other:?}")),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Config => "config",
        }
    }
}

#[derive(Default)]
pub struct RestoreGate {
    busy: Mutex<bool>,
}

impl RestoreGate {
    pub fn try_acquire(&self) -> Result<(), String> {
        let mut g = self.busy.lock().unwrap();
        if *g {
            return Err("another restore operation is already in progress".to_string());
        }
        *g = true;
        Ok(())
    }

    pub fn release(&self) {
        *self.busy.lock().unwrap() = false;
    }
}

pub fn validate_archive(archive_path: &Path) -> Result<(), String> {
    let file = File::open(archive_path).map_err(|e| format!("open backup archive: {e}"))?;
    let mut archive = ZipArchive::new(file).map_err(|e| format!("open backup archive: {e}"))?;
    if archive.len() > MAX_ARCHIVE_ENTRIES {
        return Err(format!("backup archive has too many files: {}", archive.len()));
    }
    let mut expanded_size: u64 = 0;
    let mut has_markup = false;
    let mut has_main_db = false;
    let mut seen: HashSet<String> = HashSet::with_capacity(archive.len());

    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| format!("read backup entry: {e}"))?;
        let name = normalized_archive_path(entry.name())?;
        if !seen.insert(name.clone()) {
            return Err(format!("backup archive contains duplicate path {name:?}"));
        }
        if let Some(mode) = entry.unix_mode() {
            if (mode & 0o170000) == 0o120000 {
                return Err(format!(
                    "backup archive contains unsupported symbolic link {name:?}"
                ));
            }
        }
        if name == MARKUP_NAME {
            has_markup = true;
        }
        if name == "lite.db" && !entry.is_dir() {
            has_main_db = true;
        }
        let sz = entry.size();
        if sz > MAX_ARCHIVE_SIZE || expanded_size > MAX_ARCHIVE_SIZE - sz {
            return Err(format!(
                "backup archive expands beyond the {MAX_ARCHIVE_SIZE} byte limit"
            ));
        }
        expanded_size += sz;
    }
    if !has_markup {
        return Err("invalid backup file: missing lite-backup-markup file".to_string());
    }
    if !has_main_db {
        return Err("invalid backup file: missing lite.db".to_string());
    }
    Ok(())
}

pub fn save_uploaded_backup_from_path(
    data_dir: &Path,
    src_archive: &Path,
    filename: &str,
) -> Result<PathBuf, String> {
    if !filename.to_ascii_lowercase().ends_with(".zip") {
        return Err("uploaded file must be a ZIP archive".to_string());
    }
    let meta = fs::metadata(src_archive).map_err(|e| format!("inspect uploaded backup: {e}"))?;
    if meta.len() > MAX_ARCHIVE_SIZE {
        return Err(format!(
            "backup archive exceeds the {MAX_ARCHIVE_SIZE} byte limit"
        ));
    }
    validate_archive(src_archive)?;
    fs::create_dir_all(data_dir).map_err(|e| format!("create data directory: {e}"))?;
    let temp_path = data_dir.join(format!(".backup-upload-{}.zip", random::generate_random_string(8)));
    fs::copy(src_archive, &temp_path).map_err(|e| format!("stage uploaded backup: {e}"))?;
    let final_path = data_dir.join("backup.zip");
    if let Err(e) = replace_file_safely(&temp_path, &final_path) {
        let _ = fs::remove_file(&temp_path);
        return Err(e);
    }
    Ok(final_path)
}

fn replace_file_safely(staged: &Path, final_path: &Path) -> Result<(), String> {
    if fs::rename(staged, final_path).is_ok() {
        return Ok(());
    }
    let backup_prev = final_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!(".backup-prev-{}.zip", random::generate_random_string(8)));
    if final_path.exists() {
        fs::rename(final_path, &backup_prev)
            .map_err(|e| format!("preserve previous backup: {e}"))?;
    }
    match fs::rename(staged, final_path) {
        Ok(()) => {
            let _ = fs::remove_file(&backup_prev);
            Ok(())
        }
        Err(e) => {
            if backup_prev.exists() {
                let _ = fs::rename(&backup_prev, final_path);
            }
            Err(format!("install staged backup: {e}"))
        }
    }
}

fn normalized_archive_path(name: &str) -> Result<String, String> {
    if name.is_empty() || name.contains('\\') || name.starts_with('/') {
        return Err(format!("invalid backup path {name:?}"));
    }
    let trimmed = name.trim_end_matches('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(format!("invalid backup path {name:?}"));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(format!("invalid backup path {name:?}"));
    }
    Ok(parts.join("/"))
}

// ---- Download Backup Endpoint ----

struct TempDirCleanupGuard(PathBuf);

impl Drop for TempDirCleanupGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub async fn download_backup(
    State(state): State<Arc<AppState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let scope_raw = query.get("scope").map(String::as_str).unwrap_or("");
    let scope = match BackupScope::parse(scope_raw) {
        Ok(s) => s,
        Err(e) => return respond_error(StatusCode::BAD_REQUEST, &e),
    };

    let tmp_dir = std::env::temp_dir().join(format!(
        "lite-backup-{}",
        random::generate_random_string(12)
    ));
    let content_dir = tmp_dir.join("content");
    if let Err(e) = fs::create_dir_all(&content_dir) {
        return respond_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("创建备份内容目录失败: {e}"),
        );
    }
    let cleanup_guard = TempDirCleanupGuard(tmp_dir.clone());

    let (filename, archive_path, file_len) =
        match build_backup_archive_file(&state, &tmp_dir, &content_dir, scope).await {
            Ok(v) => v,
            Err((status, msg)) => return respond_error(status, &msg),
        };

    let file = match tokio::fs::File::open(&archive_path).await {
        Ok(f) => f,
        Err(e) => {
            return respond_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("打开备份压缩包失败: {e}"),
            );
        }
    };

    let stream = futures_util::stream::unfold(
        (file, vec![0u8; 64 * 1024], cleanup_guard),
        |(mut file, mut buf, guard)| async move {
            match file.read(&mut buf).await {
                Ok(0) => None,
                Ok(n) => {
                    let chunk = buf[..n].to_vec();
                    Some((Ok::<Vec<u8>, std::io::Error>(chunk), (file, buf, guard)))
                }
                Err(e) => Some((Err(e), (file, buf, guard))),
            }
        },
    );

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/zip")
        .header(header::CONTENT_LENGTH, file_len.to_string())
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{filename}\""),
        )
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| respond_error(StatusCode::INTERNAL_SERVER_ERROR, "response error"))
}

async fn build_backup_archive_file(
    state: &Arc<AppState>,
    tmp_dir: &Path,
    content_dir: &Path,
    scope: BackupScope,
) -> Result<(String, PathBuf, u64), (StatusCode, String)> {
    let st_pre = Arc::clone(state);
    let content_pre = content_dir.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<(), (StatusCode, String)> {
        copy_persistent_files(&st_pre.db.data_dir, &content_pre)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("复制持久化配置失败: {e}")))?;

        let key_src = st_pre.db.data_dir.join(instancekey::FILE_NAME);
        if let Ok(encoded) =
            instancekey::read_encoded_from(&key_src).or_else(|_| instancekey::read_encoded())
        {
            let _ = fs::write(content_pre.join(instancekey::FILE_NAME), encoded.as_bytes());
        }

        let main_snapshot = content_pre.join("lite.db");
        backup_main_sqlite(&st_pre, &main_snapshot)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
        sanitize_config_snapshot(&main_snapshot, scope)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
        Ok(())
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("备份任务异常: {e}")))??;

    if scope == BackupScope::Full {
        let metrics_dest = content_dir.join("metrics.db");
        if let Err(e) = state.metrics.backup_sqlite(&metrics_dest).await {
            return Err((
                StatusCode::UNPROCESSABLE_ENTITY,
                format!(
                    "完整备份未生成：{e}。若使用 MySQL/PostgreSQL，请同时使用数据库自身的备份工具；也可以改用仅配置导出。"
                ),
            ));
        }
    }

    let now = Utc::now();
    let archive_path = tmp_dir.join("backup.zip");
    let archive_path_bg = archive_path.clone();
    let content_bg = content_dir.to_path_buf();
    let file_len = tokio::task::spawn_blocking(move || -> Result<u64, (StatusCode, String)> {
        build_zip_archive(&archive_path_bg, &content_bg, scope, now)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("生成备份压缩包失败: {e}")))?;
        let meta = fs::metadata(&archive_path_bg)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("检查备份压缩包失败: {e}")))?;
        Ok(meta.len())
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("压缩任务异常: {e}")))??;

    let filename = format!("Lite-{}-{}.zip", scope.as_str(), now.format("%Y%m%d-%H%M%S"));
    Ok((filename, archive_path, file_len))
}

fn copy_persistent_files(data_dir: &Path, content_dir: &Path) -> Result<(), String> {
    for rel in BACKUP_PERSISTENT_PATHS {
        let src = data_dir.join(rel);
        let Ok(meta) = fs::metadata(&src) else {
            continue;
        };
        let dst = content_dir.join(rel);
        if meta.is_dir() {
            copy_dir_all(&src, &dst)?;
        } else if meta.is_file() {
            if let Some(p) = dst.parent() {
                fs::create_dir_all(p).map_err(|e| e.to_string())?;
            }
            fs::copy(&src, &dst).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn walk_dir_entries(root: &Path) -> Result<Vec<(PathBuf, bool)>, String> {
    let mut out = Vec::new();
    fn visit(dir: &Path, out: &mut Vec<(PathBuf, bool)>) -> Result<(), String> {
        for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            let ft = entry.file_type().map_err(|e| e.to_string())?;
            if ft.is_dir() {
                out.push((path.clone(), true));
                visit(&path, out)?;
            } else if ft.is_file() {
                out.push((path, false));
            }
        }
        Ok(())
    }
    visit(root, &mut out)?;
    Ok(out)
}

fn copy_dir_all(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    for (path, is_dir) in walk_dir_entries(src)? {
        let rel = path.strip_prefix(src).map_err(|e| e.to_string())?;
        let target = dst.join(rel);
        if is_dir {
            fs::create_dir_all(&target).map_err(|e| e.to_string())?;
        } else {
            if let Some(p) = target.parent() {
                fs::create_dir_all(p).map_err(|e| e.to_string())?;
            }
            fs::copy(&path, &target).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn backup_main_sqlite(state: &AppState, destination: &Path) -> Result<(), String> {
    if destination.exists() {
        let _ = fs::remove_file(destination);
    }
    let abs = if destination.is_absolute() {
        destination.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| e.to_string())?
            .join(destination)
    };
    let safe = abs.to_string_lossy().replace('\\', "/").replace('\'', "''");
    state.db.with_conn(|conn| {
        conn.execute_batch(&format!("VACUUM INTO '{safe}';"))?;
        Ok(())
    })
}

fn sanitize_config_snapshot(path: &Path, scope: BackupScope) -> Result<(), String> {
    let conn = Connection::open(path).map_err(|e| format!("open main database snapshot: {e}"))?;
    let _ = conn.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = OFF;");

    let mut objects: HashMap<String, String> = HashMap::new();
    {
        let mut stmt = conn
            .prepare("SELECT name, type FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map_err(|e| e.to_string())?;
        for r in rows {
            let (name, typ) = r.map_err(|e| e.to_string())?;
            objects.insert(name, typ);
        }
    }

    if objects.get("configs").map(String::as_str) == Some("table") {
        let portable = [
            ("metric_db_driver", "\"sqlite\""),
            ("metric_db_dsn", "\"./data/metrics.db\""),
            ("metric_migration_target", "\"sqlite|./data/metrics.db\""),
        ];
        for (k, v) in portable {
            conn.execute(
                "INSERT INTO configs (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![k, v],
            )
            .map_err(|e| format!("normalize portable metric config {k}: {e}"))?;
        }
    }

    if scope == BackupScope::Config {
        for &table in CONFIG_ONLY_EMPTY_TABLES {
            if objects.get(table).map(String::as_str) == Some("table") {
                conn.execute(&format!("DELETE FROM \"{}\"", table), [])
                    .map_err(|e| format!("remove transient data from {table}: {e}"))?;
            }
        }
        let resets: &[(&str, &str)] = &[
            ("offline_notifications", "UPDATE offline_notifications SET last_notified = NULL"),
            ("load_notifications", "UPDATE load_notifications SET last_notified = NULL"),
            (
                "ping_loss_notifications",
                "UPDATE ping_loss_notifications SET last_notified = NULL, alert_active = 0",
            ),
        ];
        for &(table, sql) in resets {
            if objects.get(table).map(String::as_str) == Some("table") {
                let _ = conn.execute(sql, []);
            }
        }
        for (name, typ) in &objects {
            let is_legacy = matches!(
                name.as_str(),
                "records" | "records_long_term" | "gpu_records" | "ping_records"
            );
            if !is_legacy && !name.starts_with("metric_") {
                continue;
            }
            let kw = match typ.as_str() {
                "table" => "TABLE",
                "view" => "VIEW",
                _ => continue,
            };
            let _ = conn.execute(&format!("DROP {kw} IF EXISTS \"{}\"", name.replace('"', "\"\"")), []);
        }
    }
    conn.execute_batch("VACUUM;")
        .map_err(|e| format!("compact main database snapshot: {e}"))?;
    Ok(())
}

fn build_zip_archive(
    dest_zip: &Path,
    content_dir: &Path,
    scope: BackupScope,
    now: chrono::DateTime<Utc>,
) -> Result<(), String> {
    let file = File::create(dest_zip).map_err(|e| e.to_string())?;
    let mut writer = ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

    for (path, is_dir) in walk_dir_entries(content_dir)? {
        let rel = path.strip_prefix(content_dir).map_err(|e| e.to_string())?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let name = rel.to_string_lossy().replace('\\', "/");
        if name
            .rsplit('/')
            .next()
            .unwrap_or("")
            .eq_ignore_ascii_case(instancekey::FILE_NAME)
            && name != instancekey::FILE_NAME
        {
            continue;
        }
        if is_dir {
            writer
                .add_directory(format!("{name}/"), opts)
                .map_err(|e| e.to_string())?;
        } else {
            writer
                .start_file(&name, opts)
                .map_err(|e| e.to_string())?;
            let mut f = File::open(&path).map_err(|e| e.to_string())?;
            std::io::copy(&mut f, &mut writer).map_err(|e| e.to_string())?;
        }
    }

    let markup = format!(
        "此文件为 Lite-Plus 备份标记文件，请勿删除。\nThis is a Lite-Plus backup markup file, please do not delete.\n\n备份类型 / Backup Type: {}\n备份时间 / Backup Time: {}",
        scope.as_str(),
        now.to_rfc3339()
    );
    writer
        .start_file(MARKUP_NAME, opts)
        .map_err(|e| e.to_string())?;
    writer
        .write_all(markup.as_bytes())
        .map_err(|e| e.to_string())?;
    writer.finish().map_err(|e| e.to_string())?;
    Ok(())
}

// ---- Startup Backup Restore Transaction ----

#[derive(Debug, Serialize, Deserialize)]
struct RestoreJournal {
    data_dir: String,
    previous_dir: String,
    stage_dir: String,
}

/// Called BEFORE opening `lite.db` / `metrics.db` on startup.
/// If `<data_dir>/backup.zip` exists, validates, extracts into a staging directory,
/// validates SQLite quick_check + instance-key secret decryption on `lite.db`
/// (and `metrics.db` if present), aligns custom database filename when configured,
/// and swaps `<data_dir>` while leaving a pending marker until `commit_pending_restore`.
pub fn apply_pending_backup_restore(data_dir: &Path) -> Result<bool, String> {
    apply_pending_backup_restore_for_db(data_dir, None)
}

pub fn apply_pending_backup_restore_for_db(
    data_dir: &Path,
    configured_db: Option<&Path>,
) -> Result<bool, String> {
    let abs_data = resolve_abs_dir(data_dir)?;
    let parent = abs_data
        .parent()
        .ok_or_else(|| "resolve data dir parent".to_string())?;
    let pending_marker = parent.join(RESTORE_PENDING_MARKER);
    let committed_marker = parent.join(RESTORE_COMMITTED_MARKER);

    // Recover any interrupted restore first
    if pending_marker.exists() {
        if committed_marker.exists() {
            let _ = fs::remove_file(&pending_marker);
            let _ = fs::remove_file(&committed_marker);
        } else {
            let _ = rollback_pending_restore_inner(&abs_data, parent, true);
        }
    }

    let backup_zip = abs_data.join("backup.zip");
    if !backup_zip.exists() {
        return Ok(false);
    }

    log::info(
        "restore",
        &format!(
            "Detected staged backup archive at {}, validating...",
            backup_zip.display()
        ),
    );
    validate_archive(&backup_zip)?;

    let suffix = random::generate_random_string(8);
    let stage_name = format!(".lite-restore-{suffix}");
    let prev_name = format!(".lite-restore-old-{suffix}");
    let stage_dir = parent.join(&stage_name);
    let prev_dir = parent.join(&prev_name);

    let extract_res = extract_and_validate_backup(&backup_zip, &stage_dir);
    if let Err(e) = extract_res {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(e);
    }

    if let Err(e) = align_staged_main_database(&stage_dir, configured_db) {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(e);
    }

    let journal = RestoreJournal {
        data_dir: abs_data
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("data")
            .to_string(),
        previous_dir: prev_name,
        stage_dir: stage_name,
    };
    let j_bytes = serde_json::to_vec(&journal).map_err(|e| e.to_string())?;
    fs::write(&pending_marker, j_bytes).map_err(|e| format!("write restore journal: {e}"))?;

    // Swap data_dir -> prev_dir, stage_dir -> data_dir (with EBUSY/EXDEV bind-mount fallback)
    if abs_data.exists() {
        if let Err(e) = relocate_directory(&abs_data, &prev_dir) {
            let _ = fs::remove_dir_all(&stage_dir);
            let _ = fs::remove_file(&pending_marker);
            return Err(format!("move current data aside: {e}"));
        }
    }
    if let Err(e) = relocate_directory(&stage_dir, &abs_data) {
        let _ = relocate_directory(&prev_dir, &abs_data);
        let _ = fs::remove_dir_all(&stage_dir);
        let _ = fs::remove_file(&pending_marker);
        return Err(format!("activate restored data directory: {e}"));
    }
    let _ = fs::remove_file(abs_data.join("backup.zip"));
    instancekey::reload();
    log::info(
        "restore",
        "Staged backup activated; pending startup verification",
    );
    Ok(true)
}

pub fn rollback_pending_restore(data_dir: &Path) -> Result<bool, String> {
    let abs_data = resolve_abs_dir(data_dir)?;
    let Some(parent) = abs_data.parent() else {
        return Ok(false);
    };
    rollback_pending_restore_inner(&abs_data, parent, false)
}

fn rollback_pending_restore_inner(
    abs_data: &Path,
    parent: &Path,
    retire_interrupted_zip: bool,
) -> Result<bool, String> {
    let pending_marker = parent.join(RESTORE_PENDING_MARKER);
    if !pending_marker.exists() {
        return Ok(false);
    }
    let bytes = fs::read(&pending_marker).map_err(|e| format!("read restore journal: {e}"))?;
    let journal: RestoreJournal =
        serde_json::from_slice(&bytes).map_err(|e| format!("parse restore journal: {e}"))?;
    if !valid_restore_dir_name(&journal.previous_dir, ".lite-restore-old-") {
        let _ = fs::remove_file(&pending_marker);
        return Err(format!(
            "invalid restore journal previous_dir {:?}",
            journal.previous_dir
        ));
    }
    let expected_data_name = abs_data
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("data");
    if journal.data_dir != expected_data_name {
        let _ = fs::remove_file(&pending_marker);
        return Err(format!(
            "restore journal data_dir {:?} does not match {:?}",
            journal.data_dir, expected_data_name
        ));
    }
    let prev_dir = parent.join(&journal.previous_dir);
    let mut rolled_back = false;
    if prev_dir.exists() {
        clear_or_remove_dir(abs_data)?;
        relocate_directory(&prev_dir, abs_data)?;
        if retire_interrupted_zip {
            let broken = abs_data.join("backup.zip");
            if broken.exists() {
                let retired = abs_data.join(format!(
                    "backup.interrupted-{}.zip",
                    Utc::now().format("%Y%m%d-%H%M%S")
                ));
                let _ = fs::rename(&broken, &retired);
            }
        }
        rolled_back = true;
    }
    if valid_restore_dir_name(&journal.stage_dir, ".lite-restore-") {
        let _ = fs::remove_dir_all(parent.join(&journal.stage_dir));
    }
    let _ = fs::remove_file(&pending_marker);
    let _ = fs::remove_file(parent.join(RESTORE_COMMITTED_MARKER));
    instancekey::reload();
    Ok(rolled_back)
}

fn resolve_abs_dir(data_dir: &Path) -> Result<PathBuf, String> {
    if data_dir.is_absolute() {
        Ok(data_dir.to_path_buf())
    } else {
        Ok(std::env::current_dir()
            .map_err(|e| e.to_string())?
            .join(data_dir))
    }
}

fn valid_restore_dir_name(name: &str, prefix: &str) -> bool {
    !name.is_empty()
        && name.starts_with(prefix)
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
}

fn align_staged_main_database(
    stage_dir: &Path,
    configured_db: Option<&Path>,
) -> Result<(), String> {
    let Some(db_path) = configured_db else {
        return Ok(());
    };
    let Some(target_name) = db_path.file_name().and_then(|n| n.to_str()) else {
        return Ok(());
    };
    if target_name.is_empty() || target_name == "lite.db" {
        return Ok(());
    }
    let src_main = stage_dir.join("lite.db");
    let dst_main = stage_dir.join(target_name);
    if !src_main.exists() || dst_main.exists() {
        return Ok(());
    }
    fs::rename(&src_main, &dst_main)
        .map_err(|e| format!("align restored database lite.db -> {target_name}: {e}"))?;
    for suffix in ["-wal", "-shm"] {
        let src_side = stage_dir.join(format!("lite.db{suffix}"));
        let dst_side = stage_dir.join(format!("{target_name}{suffix}"));
        if src_side.exists() && !dst_side.exists() {
            fs::rename(&src_side, &dst_side)
                .map_err(|e| format!("align restored database sidecar {suffix}: {e}"))?;
        }
    }
    Ok(())
}

fn should_fallback_directory_move(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    if let Some(code) = err.raw_os_error() {
        if matches!(code, libc::EBUSY | libc::EXDEV | libc::EEXIST | libc::ENOTEMPTY | libc::EACCES)
        {
            return true;
        }
    }
    if matches!(
        err.kind(),
        std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::PermissionDenied
    ) {
        return true;
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("busy")
        || msg.contains("cross-device")
        || msg.contains("not empty")
        || msg.contains("already exists")
        || msg.contains("cannot replace")
}

/// Moves directory contents from `src` to `dst`, falling back to per-entry moves/copies
/// when `fs::rename` fails on Docker bind-mounted directories (EBUSY / EXDEV).
pub fn relocate_directory(src: &Path, dst: &Path) -> Result<(), String> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(err) if should_fallback_directory_move(&err) => {
            fs::create_dir_all(dst)
                .map_err(|e| format!("create relocate target {}: {e}", dst.display()))?;
            let entries = fs::read_dir(src)
                .map_err(|e| format!("read relocate source {}: {e}", src.display()))?;
            for entry in entries {
                let entry = entry.map_err(|e| e.to_string())?;
                let from = entry.path();
                let to = dst.join(entry.file_name());
                move_path_fallback(&from, &to)?;
            }
            let _ = fs::remove_dir(src);
            Ok(())
        }
        Err(err) => Err(err.to_string()),
    }
}

fn clear_or_remove_dir(dir: &Path) -> Result<(), String> {
    if !dir.exists() {
        return Ok(());
    }
    if fs::remove_dir_all(dir).is_ok() {
        return Ok(());
    }
    // Bind mount point cannot be removed itself; remove every child inside it instead.
    let entries = fs::read_dir(dir).map_err(|e| format!("read {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let p = entry.path();
        let meta = fs::symlink_metadata(&p).map_err(|e| e.to_string())?;
        if meta.is_dir() {
            fs::remove_dir_all(&p).map_err(|e| e.to_string())?;
        } else {
            fs::remove_file(&p).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn move_path_fallback(src: &Path, dst: &Path) -> Result<(), String> {
    if fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    copy_path_preserving_symlinks(src, dst)?;
    let meta = fs::symlink_metadata(src).map_err(|e| e.to_string())?;
    if meta.is_dir() {
        fs::remove_dir_all(src).map_err(|e| e.to_string())?;
    } else {
        fs::remove_file(src).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn copy_path_preserving_symlinks(src: &Path, dst: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(src).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() {
        let target = fs::read_link(src).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&target, dst).map_err(|e| e.to_string())?;
        }
        #[cfg(windows)]
        {
            if target.is_dir() {
                std::os::windows::fs::symlink_dir(&target, dst).map_err(|e| e.to_string())?;
            } else {
                std::os::windows::fs::symlink_file(&target, dst).map_err(|e| e.to_string())?;
            }
        }
        return Ok(());
    }
    if meta.is_dir() {
        fs::create_dir_all(dst).map_err(|e| e.to_string())?;
        for entry in fs::read_dir(src).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            copy_path_preserving_symlinks(&entry.path(), &dst.join(entry.file_name()))?;
        }
        return Ok(());
    }
    if let Some(p) = dst.parent() {
        fs::create_dir_all(p).map_err(|e| e.to_string())?;
    }
    fs::copy(src, dst).map_err(|e| e.to_string())?;
    let _ = fs::set_permissions(dst, meta.permissions());
    Ok(())
}

pub fn has_pending_restore(data_dir: &Path) -> bool {
    let abs = if data_dir.is_absolute() {
        data_dir.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(data_dir)
    };
    abs.parent()
        .map(|p| p.join(RESTORE_PENDING_MARKER).exists())
        .unwrap_or(false)
}

pub fn commit_pending_restore(data_dir: &Path, accounts: &AccountService) -> Result<(), String> {
    let abs = if data_dir.is_absolute() {
        data_dir.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| e.to_string())?
            .join(data_dir)
    };
    let Some(parent) = abs.parent() else {
        return Ok(());
    };
    let pending_marker = parent.join(RESTORE_PENDING_MARKER);
    if !pending_marker.exists() {
        return Ok(());
    }
    accounts
        .delete_all_sessions()
        .map_err(|e| format!("invalidate restored login sessions: {e}"))?;
    let committed_marker = parent.join(RESTORE_COMMITTED_MARKER);
    let _ = fs::write(&committed_marker, b"ok");
    if let Ok(bytes) = fs::read(&pending_marker) {
        if let Ok(journal) = serde_json::from_slice::<RestoreJournal>(&bytes) {
            let prev_dir = parent.join(&journal.previous_dir);
            if prev_dir.exists() {
                let _ = fs::remove_dir_all(&prev_dir);
            }
        }
    }
    let _ = fs::remove_file(&pending_marker);
    let _ = fs::remove_file(&committed_marker);
    log::info("restore", "Backup restore committed successfully");
    Ok(())
}

fn extract_and_validate_backup(zip_path: &Path, stage_dir: &Path) -> Result<(), String> {
    extract_and_validate_backup_with_limit(zip_path, stage_dir, MAX_ARCHIVE_SIZE)
}

pub fn extract_and_validate_backup_with_limit(
    zip_path: &Path,
    stage_dir: &Path,
    max_expanded_bytes: u64,
) -> Result<(), String> {
    fs::create_dir_all(stage_dir).map_err(|e| format!("create restore stage dir: {e}"))?;
    let file = File::open(zip_path).map_err(|e| format!("open backup archive: {e}"))?;
    let mut archive = ZipArchive::new(file).map_err(|e| format!("open backup archive: {e}"))?;
    if archive.len() > MAX_ARCHIVE_ENTRIES {
        return Err(format!("backup archive has too many files: {}", archive.len()));
    }

    let mut total_extracted: u64 = 0;
    let mut seen: HashSet<String> = HashSet::with_capacity(archive.len());
    for i in 0..archive.len() {
        let entry = archive.by_index(i).map_err(|e| e.to_string())?;
        let name = normalized_archive_path(entry.name())?;
        if !seen.insert(name.clone()) {
            return Err(format!("backup archive contains duplicate path {name:?}"));
        }
        if let Some(mode) = entry.unix_mode() {
            if (mode & 0o170000) == 0o120000 {
                return Err(format!(
                    "backup archive contains unsupported symbolic link {name:?}"
                ));
            }
        }
        let target = stage_dir.join(&name);
        if entry.is_dir() {
            fs::create_dir_all(&target).map_err(|e| e.to_string())?;
            continue;
        }
        if let Some(p) = target.parent() {
            fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
        let remaining = max_expanded_bytes.saturating_sub(total_extracted);
        let mut out = File::create(&target).map_err(|e| e.to_string())?;
        let mut limited = entry.take(remaining.saturating_add(1));
        let copied = std::io::copy(&mut limited, &mut out).map_err(|e| e.to_string())?;
        if copied > remaining {
            drop(out);
            let _ = fs::remove_file(&target);
            return Err(format!(
                "backup archive expands beyond the {max_expanded_bytes} byte limit"
            ));
        }
        total_extracted += copied;
    }

    validate_restored_sqlite(&stage_dir.join("lite.db"), "lite.db")?;
    validate_staged_backup_secrets(stage_dir, &stage_dir.join("lite.db"))?;
    let metrics_db = stage_dir.join("metrics.db");
    if metrics_db.exists() {
        validate_restored_sqlite(&metrics_db, "metrics.db")?;
    }
    Ok(())
}

/// Validates that any `enc:v1:` encrypted 2FA secrets in the staged `lite.db`
/// can be decrypted with the staged (or active) `lite-instance.key`, matching Go
/// `dbcore/restore_key.go:validateStagedBackupSecrets`.
fn validate_staged_backup_secrets(stage_dir: &Path, db_path: &Path) -> Result<(), String> {
    let staged_key_path = stage_dir.join(instancekey::FILE_NAME);
    let staged_key = if staged_key_path.exists() {
        let encoded = instancekey::read_encoded_from(&staged_key_path)
            .map_err(|e| format!("invalid staged instance key: {e}"))?;
        Some(instancekey::decode_encoded(&encoded)?)
    } else {
        None
    };

    let conn = Connection::open_with_flags(db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| format!("open restored lite.db for secret validation: {e}"))?;
    let has_users: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='users')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if !has_users {
        return Ok(());
    }
    let mut stmt = match conn.prepare("SELECT two_factor FROM users WHERE two_factor LIKE 'enc:v1:%'")
    {
        Ok(s) => s,
        Err(_) => return Ok(()),
    };
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(|e| format!("query restored encrypted secrets: {e}"))?;
    let mut encrypted = Vec::new();
    for row in rows {
        let val = row.map_err(|e| format!("read restored encrypted secret: {e}"))?;
        if let Some(rest) = val.strip_prefix(secretcrypt::PREFIX) {
            encrypted.push(rest.to_string());
        }
    }
    if encrypted.is_empty() {
        return Ok(());
    }
    let key = match staged_key {
        Some(k) => k,
        None => instancekey::load().map_err(|_| {
            "backup instance key does not match the restored database".to_string()
        })?,
    };
    for rest in &encrypted {
        if secretcrypt::decrypt_with_key(rest, &key).is_err() {
            return Err("backup instance key does not match the restored database".to_string());
        }
    }
    Ok(())
}

fn validate_restored_sqlite(path: &Path, label: &str) -> Result<(), String> {
    let mut f = File::open(path).map_err(|e| format!("open restored {label}: {e}"))?;
    let mut hdr = [0u8; 16];
    f.read_exact(&mut hdr)
        .map_err(|e| format!("read restored {label} header: {e}"))?;
    if &hdr != b"SQLite format 3\0" {
        return Err(format!("restored {label} is not a valid SQLite database"));
    }
    let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| format!("open restored {label}: {e}"))?;
    let check: String = conn
        .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))
        .map_err(|e| format!("inspect restored {label}: {e}"))?;
    if check != "ok" {
        return Err(format!("restored {label} failed integrity check: {check}"));
    }
    Ok(())
}
