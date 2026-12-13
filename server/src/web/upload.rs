use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Extension, Multipart, State};
use axum::http::StatusCode;
use axum::response::Response;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::rpc::PrincipalType;
use crate::utils::{log, themehttp};
use crate::web::api_admin;
use crate::web::auth::{respond_error, respond_success, respond_success_message, AuthContext};
use crate::web::backup;
use crate::web::state::AppState;

pub const CHUNK_SIZE: u64 = 5 * 1024 * 1024;
const DEFAULT_MAX_RESERVED_SIZE: u64 = 8 << 30;
const DEFAULT_MAX_SESSIONS: usize = 2;
const DEFAULT_SESSION_TTL_SECS: i64 = 24 * 3600;
const MAX_THEME_ARCHIVE_SIZE: u64 = themehttp::MAX_ARCHIVE;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Purpose {
    Backup,
    Theme,
}

impl Purpose {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Backup => "backup",
            Self::Theme => "theme",
        }
    }

    pub fn max_size(&self) -> u64 {
        match self {
            Self::Backup => backup::MAX_ARCHIVE_SIZE,
            Self::Theme => MAX_THEME_ARCHIVE_SIZE,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadMetadata {
    pub purpose: Purpose,
    pub size: u64,
    pub filename: String,
    pub owner: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct UploadSession {
    pub id: String,
    pub metadata: UploadMetadata,
    pub directory: PathBuf,
    pub archive_path: PathBuf,
}

#[derive(Debug)]
pub enum UploadError {
    NotFound,
    Conflict(String),
    BadRequest(String),
}

pub struct UploadStore {
    root: PathBuf,
    mu: Mutex<HashSet<String>>, // finalizing upload IDs
}

impl UploadStore {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            mu: Mutex::new(HashSet::new()),
        }
    }

    pub fn cleanup_all(&self) -> Result<(), String> {
        let _guard = self.mu.lock().unwrap();
        let Ok(entries) = fs::read_dir(&self.root) else {
            return Ok(());
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if entry.path().is_dir() && valid_upload_id(&name) {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
        Ok(())
    }

    pub fn init(
        &self,
        owner: &str,
        purpose: Purpose,
        filename: &str,
        size: u64,
    ) -> Result<UploadSession, UploadError> {
        let finalizing = self.mu.lock().unwrap();
        let owner = owner.trim();
        if owner.is_empty() {
            return Err(UploadError::BadRequest("upload owner is required".to_string()));
        }
        let max_size = purpose.max_size();
        if size == 0 || size > max_size {
            return Err(UploadError::BadRequest(format!(
                "size must be between 1 and {max_size} bytes"
            )));
        }
        let filename = safe_filename(filename);
        if filename.is_empty() {
            return Err(UploadError::BadRequest("filename is required".to_string()));
        }
        self.cleanup_expired_locked(&finalizing);

        let sessions = self.sessions_locked();
        let mut owner_sessions = 0usize;
        let mut reserved: u64 = 0;
        for s in sessions {
            reserved = reserved.saturating_add(s.metadata.size);
            if s.metadata.owner == owner {
                owner_sessions += 1;
            }
        }
        if owner_sessions >= DEFAULT_MAX_SESSIONS {
            return Err(UploadError::Conflict(
                "too many uploads are already in progress".to_string(),
            ));
        }
        if size > DEFAULT_MAX_RESERVED_SIZE.saturating_sub(reserved) {
            return Err(UploadError::Conflict(
                "temporary upload storage limit reached".to_string(),
            ));
        }

        let id = uuid::Uuid::new_v4().to_string();
        let directory = self.root.join(&id);
        ensure_dir_0700(&self.root)
            .map_err(|e| UploadError::BadRequest(format!("create upload root: {e}")))?;
        ensure_dir_0700(&directory)
            .map_err(|e| UploadError::BadRequest(format!("create upload directory: {e}")))?;
        let metadata = UploadMetadata {
            purpose,
            size,
            filename,
            owner: owner.to_string(),
            updated_at: Utc::now(),
        };
        if let Err(e) = write_metadata(&directory, &metadata) {
            let _ = fs::remove_dir_all(&directory);
            return Err(UploadError::BadRequest(e));
        }
        Ok(UploadSession {
            id,
            metadata,
            directory,
            archive_path: PathBuf::new(),
        })
    }

    pub fn save_chunk(
        &self,
        owner: &str,
        upload_id: &str,
        index: u64,
        bytes: &[u8],
    ) -> Result<(), UploadError> {
        let finalizing = self.mu.lock().unwrap();
        if finalizing.contains(upload_id) {
            return Err(UploadError::BadRequest(
                "upload is already being finalized".to_string(),
            ));
        }
        let mut session = self.load_locked(owner, upload_id)?;
        let expected = expected_chunk_size(session.metadata.size, index)?;
        if bytes.len() as u64 != expected {
            return Err(UploadError::BadRequest(format!(
                "chunk {index} has size {}, want {expected}",
                bytes.len()
            )));
        }
        let tmp = session.directory.join(format!(".{index}.part.tmp"));
        write_bytes_0600(&tmp, bytes)
            .map_err(|e| UploadError::BadRequest(format!("write chunk: {e}")))?;
        let chunk_path = session.directory.join(format!("{index}.part"));
        if chunk_path.exists() {
            let _ = fs::remove_file(&chunk_path);
        }
        fs::rename(&tmp, &chunk_path)
            .map_err(|e| UploadError::BadRequest(format!("publish chunk: {e}")))?;
        session.metadata.updated_at = Utc::now();
        write_metadata(&session.directory, &session.metadata).map_err(UploadError::BadRequest)
    }

    pub fn merge_and_finalize<F>(
        &self,
        owner: &str,
        upload_id: &str,
        finalize: F,
    ) -> Result<(String, Value), UploadError>
    where
        F: FnOnce(&UploadSession) -> Result<(String, Value), String>,
    {
        // Hold the lock only long enough to claim `upload_id` and validate metadata;
        // perform the potentially multi-GB merge + fsync + finalize outside the lock.
        let mut session = {
            let mut finalizing = self.mu.lock().unwrap();
            if finalizing.contains(upload_id) {
                return Err(UploadError::BadRequest(
                    "upload is already being finalized".to_string(),
                ));
            }
            let session = self.load_locked(owner, upload_id)?;
            finalizing.insert(upload_id.to_string());
            session
        };

        struct FinalizingGuard<'a> {
            mu: &'a Mutex<HashSet<String>>,
            id: String,
        }
        impl Drop for FinalizingGuard<'_> {
            fn drop(&mut self) {
                if let Ok(mut g) = self.mu.lock() {
                    g.remove(&self.id);
                }
            }
        }
        let _guard = FinalizingGuard {
            mu: &self.mu,
            id: upload_id.to_string(),
        };

        self.merge_session_files(&mut session)?;
        let res = finalize(&session);

        match res {
            Ok(out) => {
                if let Err(e) = fs::remove_dir_all(&session.directory) {
                    log::error(
                        "upload",
                        &format!("Completed upload {upload_id} but could not remove temp dir: {e}"),
                    );
                }
                Ok(out)
            }
            Err(e) => {
                let _ = fs::remove_file(&session.archive_path);
                let mut meta = session.metadata.clone();
                meta.updated_at = Utc::now();
                let _ = write_metadata(&session.directory, &meta);
                Err(UploadError::BadRequest(e))
            }
        }
    }

    pub fn cancel(&self, owner: &str, upload_id: &str) -> Result<(), UploadError> {
        let finalizing = self.mu.lock().unwrap();
        if finalizing.contains(upload_id) {
            return Err(UploadError::BadRequest(
                "upload is already being finalized".to_string(),
            ));
        }
        if !valid_upload_id(upload_id) {
            return Err(UploadError::BadRequest("invalid upload id".to_string()));
        }
        match self.load_locked(owner, upload_id) {
            Ok(session) => {
                let _ = fs::remove_dir_all(&session.directory);
                Ok(())
            }
            Err(UploadError::NotFound) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn merge_session_files(&self, session: &mut UploadSession) -> Result<(), UploadError> {
        session.metadata.updated_at = Utc::now();
        write_metadata(&session.directory, &session.metadata).map_err(UploadError::BadRequest)?;

        let tmp_path = session.directory.join(".merged.zip.tmp");
        let mut out = File::create(&tmp_path)
            .map_err(|e| UploadError::BadRequest(format!("create merged archive: {e}")))?;
        let total_chunks = chunk_count(session.metadata.size);
        for idx in 0..total_chunks {
            let chunk_path = session.directory.join(format!("{idx}.part"));
            let meta = fs::metadata(&chunk_path).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    UploadError::BadRequest(format!("chunk {idx} is missing"))
                } else {
                    UploadError::BadRequest(format!("read chunk {idx}: {e}"))
                }
            })?;
            let expected = expected_chunk_size(session.metadata.size, idx)?;
            if meta.len() != expected {
                return Err(UploadError::BadRequest(format!(
                    "chunk {idx} has size {}, want {expected}",
                    meta.len()
                )));
            }
            let mut chunk = File::open(&chunk_path)
                .map_err(|e| UploadError::BadRequest(format!("open chunk {idx}: {e}")))?;
            std::io::copy(&mut chunk, &mut out)
                .map_err(|e| UploadError::BadRequest(format!("merge chunk {idx}: {e}")))?;
        }
        out.sync_all()
            .map_err(|e| UploadError::BadRequest(format!("sync merged archive: {e}")))?;
        drop(out);

        let archive_path = session.directory.join("archive.zip");
        if archive_path.exists() {
            let _ = fs::remove_file(&archive_path);
        }
        fs::rename(&tmp_path, &archive_path)
            .map_err(|e| UploadError::BadRequest(format!("publish merged archive: {e}")))?;
        session.archive_path = archive_path;
        Ok(())
    }

    fn load_locked(&self, owner: &str, upload_id: &str) -> Result<UploadSession, UploadError> {
        if !valid_upload_id(upload_id) {
            return Err(UploadError::BadRequest("invalid upload id".to_string()));
        }
        let dir = self.root.join(upload_id);
        let meta = match read_metadata(&dir) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(UploadError::NotFound),
            Err(e) => return Err(UploadError::BadRequest(e.to_string())),
        };
        if meta.owner != owner {
            return Err(UploadError::NotFound);
        }
        if meta.updated_at < Utc::now() - ChronoDuration::seconds(DEFAULT_SESSION_TTL_SECS) {
            let _ = fs::remove_dir_all(&dir);
            return Err(UploadError::NotFound);
        }
        if meta.size == 0 || meta.size > meta.purpose.max_size() {
            return Err(UploadError::BadRequest("invalid upload metadata".to_string()));
        }
        Ok(UploadSession {
            id: upload_id.to_string(),
            metadata: meta,
            directory: dir,
            archive_path: PathBuf::new(),
        })
    }

    fn cleanup_expired_locked(&self, finalizing: &HashSet<String>) {
        let Ok(entries) = fs::read_dir(&self.root) else {
            return;
        };
        let cutoff = Utc::now() - ChronoDuration::seconds(DEFAULT_SESSION_TTL_SECS);
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !entry.path().is_dir() || !valid_upload_id(&name) || finalizing.contains(&name) {
                continue;
            }
            match read_metadata(&entry.path()) {
                Ok(m) if m.updated_at >= cutoff => {}
                _ => {
                    let _ = fs::remove_dir_all(entry.path());
                }
            }
        }
    }

    fn sessions_locked(&self) -> Vec<UploadSession> {
        let Ok(entries) = fs::read_dir(&self.root) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !entry.path().is_dir() || !valid_upload_id(&name) {
                continue;
            }
            if let Ok(m) = read_metadata(&entry.path()) {
                out.push(UploadSession {
                    id: name,
                    metadata: m,
                    directory: entry.path(),
                    archive_path: PathBuf::new(),
                });
            }
        }
        out
    }
}

fn ensure_dir_0700(path: &Path) -> std::io::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn write_bytes_0600(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn write_metadata(dir: &Path, meta: &UploadMetadata) -> Result<(), String> {
    let data = serde_json::to_vec(meta).map_err(|e| format!("encode upload metadata: {e}"))?;
    let tmp = dir.join(".upload.json.tmp");
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp)
        .map_err(|e| format!("create upload metadata: {e}"))?;
    f.write_all(&data)
        .map_err(|e| format!("write upload metadata: {e}"))?;
    f.sync_all()
        .map_err(|e| format!("sync upload metadata: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    drop(f);
    let dest = dir.join("upload.json");
    if dest.exists() {
        let _ = fs::remove_file(&dest);
    }
    fs::rename(&tmp, &dest).map_err(|e| format!("publish upload metadata: {e}"))
}

fn read_metadata(dir: &Path) -> Result<UploadMetadata, std::io::Error> {
    let data = fs::read(dir.join("upload.json"))?;
    serde_json::from_slice(&data)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

fn valid_upload_id(id: &str) -> bool {
    uuid::Uuid::parse_str(id)
        .map(|u| u.to_string() == id.to_ascii_lowercase())
        .unwrap_or(false)
}

fn safe_filename(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let base = replaced.rsplit('/').next().unwrap_or("");
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string();
    if cleaned == "." || cleaned == ".." {
        return String::new();
    }
    cleaned.chars().take(240).collect()
}

pub fn chunk_count(size: u64) -> u64 {
    size.div_ceil(CHUNK_SIZE)
}

fn expected_chunk_size(size: u64, index: u64) -> Result<u64, UploadError> {
    let count = chunk_count(size);
    if size == 0 || index >= count {
        return Err(UploadError::BadRequest("invalid chunk index".to_string()));
    }
    if index + 1 == count {
        Ok(size - index * CHUNK_SIZE)
    } else {
        Ok(CHUNK_SIZE)
    }
}

fn upload_owner(auth: &AuthContext) -> String {
    match auth.principal.kind {
        PrincipalType::User => format!("admin:user:{}", auth.principal.user_uuid),
        PrincipalType::ApiKey => "admin:api-key".to_string(),
        _ => "admin:unknown".to_string(),
    }
}

fn respond_upload_err(err: UploadError) -> Response {
    match err {
        UploadError::NotFound => respond_error(StatusCode::NOT_FOUND, "upload not found or expired"),
        UploadError::Conflict(m) => respond_error(StatusCode::CONFLICT, &m),
        UploadError::BadRequest(m) => respond_error(StatusCode::BAD_REQUEST, &m),
    }
}

// ---- HTTP Handlers ----

#[derive(Deserialize)]
pub struct InitReq {
    pub purpose: Purpose,
    pub size: u64,
    #[serde(default)]
    pub filename: String,
}

pub async fn upload_init(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    axum::Json(req): axum::Json<InitReq>,
) -> Response {
    handle_upload_init(&state, &upload_owner(&auth), req, false)
}

pub fn handle_upload_init(
    state: &AppState,
    owner: &str,
    req: InitReq,
    backup_only: bool,
) -> Response {
    if backup_only && req.purpose != Purpose::Backup {
        return respond_error(
            StatusCode::BAD_REQUEST,
            "unsupported upload purpose for installation",
        );
    }
    let filename = if req.filename.is_empty() {
        format!("{}.zip", req.purpose.as_str())
    } else {
        req.filename
    };
    match state.uploads.init(owner, req.purpose, &filename, req.size) {
        Ok(session) => respond_success(json!({
            "upload_id": session.id,
            "chunk_size": CHUNK_SIZE,
            "chunks": chunk_count(session.metadata.size),
        })),
        Err(e) => respond_upload_err(e),
    }
}

pub async fn upload_chunk(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    multipart: Multipart,
) -> Response {
    handle_upload_chunk(state, upload_owner(&auth), multipart).await
}

pub async fn handle_upload_chunk(
    state: Arc<AppState>,
    owner: String,
    mut multipart: Multipart,
) -> Response {
    let mut upload_id = String::new();
    let mut chunk_index: Option<u64> = None;
    let mut chunk_data: Option<Vec<u8>> = None;

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        match name.as_str() {
            "upload_id" => {
                if let Ok(t) = field.text().await {
                    upload_id = t.trim().to_string();
                }
            }
            "chunk_index" => {
                if let Ok(t) = field.text().await {
                    match t.trim().parse::<u64>() {
                        Ok(idx) => chunk_index = Some(idx),
                        Err(_) => {
                            return respond_error(
                                StatusCode::BAD_REQUEST,
                                "chunk_index must be an integer",
                            );
                        }
                    }
                }
            }
            "chunk_data" => match field.bytes().await {
                Ok(b) => chunk_data = Some(b.to_vec()),
                Err(e) => {
                    return respond_error(
                        StatusCode::BAD_REQUEST,
                        &format!("get chunk data: {e}"),
                    );
                }
            },
            _ => {}
        }
    }

    let Some(index) = chunk_index else {
        return respond_error(StatusCode::BAD_REQUEST, "chunk_index must be an integer");
    };
    let Some(bytes) = chunk_data else {
        return respond_error(StatusCode::BAD_REQUEST, "get chunk data: missing chunk_data");
    };

    let res = tokio::task::spawn_blocking(move || {
        state.uploads.save_chunk(&owner, &upload_id, index, &bytes)
    })
    .await;

    match res {
        Ok(Ok(())) => respond_success(json!({ "received": true, "chunk_index": index })),
        Ok(Err(e)) => respond_upload_err(e),
        Err(e) => respond_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("save chunk task failed: {e}"),
        ),
    }
}

#[derive(Deserialize)]
pub struct UploadIdReq {
    pub upload_id: String,
}

pub async fn upload_merge(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    axum::Json(req): axum::Json<UploadIdReq>,
) -> Response {
    handle_upload_merge(state, upload_owner(&auth), req.upload_id, false).await
}

pub async fn handle_upload_merge(
    state: Arc<AppState>,
    owner: String,
    upload_id: String,
    install_mode: bool,
) -> Response {
    let st_for_task = Arc::clone(&state);
    let res = tokio::task::spawn_blocking(move || {
        let st_ref = Arc::clone(&st_for_task);
        let schedule_restart = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let schedule_restart_cb = Arc::clone(&schedule_restart);
        let out = st_for_task.uploads.merge_and_finalize(
            &owner,
            &upload_id,
            move |session| match session.metadata.purpose {
                Purpose::Backup => {
                    st_ref.restore_gate.try_acquire()?;
                    let staged = match backup::save_uploaded_backup_from_path(
                        &st_ref.db.data_dir,
                        &session.archive_path,
                        &session.metadata.filename,
                    ) {
                        Ok(p) => p,
                        Err(e) => {
                            st_ref.restore_gate.release();
                            return Err(e);
                        }
                    };
                    if st_ref
                        .auto_exit_on_backup_restore
                        .load(std::sync::atomic::Ordering::Relaxed)
                    {
                        schedule_restart_cb.store(true, std::sync::atomic::Ordering::Relaxed);
                    } else {
                        st_ref.restore_gate.release();
                    }
                    let msg = if install_mode {
                        "backup uploaded; restarting to restore".to_string()
                    } else {
                        "Backup uploaded successfully. The service will restart and apply the backup."
                            .to_string()
                    };
                    Ok((msg, json!({ "path": staged.to_string_lossy() })))
                }
                Purpose::Theme => {
                    if install_mode {
                        return Err("unsupported upload purpose for installation".to_string());
                    }
                    let info = api_admin::extract_and_validate_theme(&st_ref, &session.archive_path)?;
                    Ok((
                        "主题上传成功".to_string(),
                        serde_json::to_value(info).unwrap_or(Value::Null),
                    ))
                }
            },
        );
        (out, schedule_restart.load(std::sync::atomic::Ordering::Relaxed))
    })
    .await;

    match res {
        Ok((Ok((msg, data)), schedule_restart)) => {
            if schedule_restart {
                let gate_state = Arc::clone(&state);
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    log::info(
                        if install_mode { "install" } else { "admin-api" },
                        "Backup uploaded, restarting service in 2 seconds to apply on startup...",
                    );
                    gate_state.restore_gate.release();
                    std::process::exit(0);
                });
            }
            respond_success_message(&msg, data)
        }
        Ok((Err(e), _)) => respond_upload_err(e),
        Err(e) => respond_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("merge upload task failed: {e}"),
        ),
    }
}

pub async fn upload_cancel(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    axum::Json(req): axum::Json<UploadIdReq>,
) -> Response {
    handle_upload_cancel(&state, &upload_owner(&auth), &req.upload_id)
}

pub fn handle_upload_cancel(state: &AppState, owner: &str, upload_id: &str) -> Response {
    match state.uploads.cancel(owner, upload_id) {
        Ok(()) => respond_success(json!({})),
        Err(e) => respond_upload_err(e),
    }
}
