use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use rusqlite::{Connection, OpenFlags};

use crate::database::schema;

pub const DEFAULT_DATABASE_FILE: &str = "./data/lite.db";
pub const DEFAULT_PLUS_HTTP_LISTEN: &str = "0.0.0.0:28777";
const HTTP_LISTEN_MARKER: &str = ".http-listen";
const LEGACY_HTTP_LISTEN_MARKER: &str = ".legacy-http-listen";
const LITE_ENV_FILE_NAME: &str = "lite.env";
pub const SYSTEM_VERSION_KEY: &str = "system_version";

#[derive(Debug, Clone, Copy, Default)]
pub struct SqliteFileSizes {
    pub database: i64,
    pub wal: i64,
    pub shm: i64,
}

impl SqliteFileSizes {
    pub fn total(&self) -> i64 {
        self.database + self.wal + self.shm
    }
}

pub struct DbCore {
    pub db_path: PathBuf,
    pub data_dir: PathBuf,
    pub existed_at_startup: bool,
    write_conn: Mutex<Connection>,
    maintenance_mu: Mutex<()>,
}

impl DbCore {
    pub fn open(db_path: impl AsRef<Path>, data_dir: impl AsRef<Path>) -> Result<Self, String> {
        let db_path = db_path.as_ref().to_path_buf();
        let data_dir = data_dir.as_ref().to_path_buf();
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| format!("create db dir: {e}"))?;
            }
        }
        fs::create_dir_all(&data_dir).map_err(|e| format!("create data dir: {e}"))?;

        let existed_at_startup = db_path.exists();
        let conn = Connection::open(&db_path).map_err(|e| format!("open sqlite db: {e}"))?;
        apply_pragmas(&conn)?;
        schema::init_schema(&conn).map_err(|e| format!("init schema: {e}"))?;

        Ok(Self {
            db_path,
            data_dir,
            existed_at_startup,
            write_conn: Mutex::new(conn),
            maintenance_mu: Mutex::new(()),
        })
    }

    pub fn open_in_memory(data_dir: impl AsRef<Path>) -> Result<Self, String> {
        let data_dir = data_dir.as_ref().to_path_buf();
        fs::create_dir_all(&data_dir).map_err(|e| format!("create data dir: {e}"))?;
        let conn = Connection::open_in_memory().map_err(|e| format!("open memory sqlite: {e}"))?;
        schema::init_schema(&conn).map_err(|e| format!("init schema: {e}"))?;
        Ok(Self {
            db_path: PathBuf::from(":memory:"),
            data_dir,
            existed_at_startup: false,
            write_conn: Mutex::new(conn),
            maintenance_mu: Mutex::new(()),
        })
    }

    pub fn with_conn<T, F>(&self, f: F) -> Result<T, String>
    where
        F: FnOnce(&Connection) -> Result<T, rusqlite::Error>,
    {
        let guard = self.write_conn.lock().unwrap();
        f(&guard).map_err(|e| e.to_string())
    }

    pub fn with_conn_mut<T, F>(&self, f: F) -> Result<T, String>
    where
        F: FnOnce(&mut Connection) -> Result<T, rusqlite::Error>,
    {
        let mut guard = self.write_conn.lock().unwrap();
        f(&mut guard).map_err(|e| e.to_string())
    }

    pub fn storage_files(&self) -> Result<SqliteFileSizes, String> {
        sqlite_file_set_sizes(&self.db_path)
    }

    pub fn storage_size(&self) -> Result<i64, String> {
        Ok(self.storage_files()?.total())
    }

    pub fn reclaim_space(&self) -> Result<(), String> {
        let _maint = self.maintenance_mu.lock().unwrap();
        let guard = self.write_conn.lock().unwrap();
        checkpoint_wal(&guard)?;
        guard
            .execute_batch("VACUUM;")
            .map_err(|e| format!("vacuum main database: {e}"))?;
        checkpoint_wal(&guard)?;
        Ok(())
    }

    pub fn user_count(&self) -> Result<i64, String> {
        self.with_conn(|conn| conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0)))
    }
}

fn apply_pragmas(conn: &Connection) -> Result<(), String> {
    let cache_kb = main_database_cache_size_kb();
    conn.execute_batch(&format!(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA busy_timeout = 5000;
         PRAGMA wal_autocheckpoint = 256;
         PRAGMA journal_size_limit = 1048576;
         PRAGMA cache_size = -{cache_kb};
         PRAGMA temp_store = MEMORY;
         PRAGMA wal_checkpoint(TRUNCATE);"
    ))
    .map_err(|e| format!("apply sqlite pragmas: {e}"))?;
    Ok(())
}

fn checkpoint_wal(conn: &Connection) -> Result<(), String> {
    let (busy, log_frames, checkpointed): (i64, i64, i64) = conn
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .map_err(|e| format!("checkpoint main database WAL: {e}"))?;
    if busy != 0 {
        return Err(format!(
            "checkpoint main database WAL: database is busy ({log_frames} log frames, {checkpointed} checkpointed)"
        ));
    }
    Ok(())
}

fn main_database_cache_size_kb() -> u32 {
    // Matches Go sqlite_resources.go default cache budget (2 MiB minimum, capped cleanly).
    4096
}

pub fn sqlite_file_set_sizes(path: &Path) -> Result<SqliteFileSizes, String> {
    let s = path.to_string_lossy();
    let clean = s
        .trim()
        .strip_prefix("file:")
        .unwrap_or(s.trim())
        .split('?')
        .next()
        .unwrap_or("");
    if clean.is_empty() || clean == ":memory:" || s.to_ascii_lowercase().contains("mode=memory") {
        return Err("database is not backed by a local file".to_string());
    }
    let mut sizes = SqliteFileSizes::default();
    let mut found_db = false;
    for suffix in ["", "-wal", "-shm"] {
        let p = format!("{clean}{suffix}");
        match fs::metadata(&p) {
            Ok(meta) => match suffix {
                "" => {
                    sizes.database = meta.len() as i64;
                    found_db = true;
                }
                "-wal" => sizes.wal = meta.len() as i64,
                "-shm" => sizes.shm = meta.len() as i64,
                _ => {}
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(format!("stat database file \"{p}\": {err}")),
        }
    }
    if !found_db {
        return Err(format!("database file \"{clean}\" does not exist"));
    }
    Ok(sizes)
}

pub fn validate_sqlite_file(path: &Path, label: &str) -> Result<(), String> {
    let header = fs::read(path).map_err(|e| format!("open restored {label}: {e}"))?;
    if header.len() < 16 || &header[..16] != b"SQLite format 3\0" {
        return Err(format!("restored {label} is not a valid SQLite database"));
    }
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("open restored {label}: {e}"))?;
    let check: String = conn
        .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))
        .map_err(|e| format!("inspect restored {label}: {e}"))?;
    if check != "ok" {
        return Err(format!("restored {label} failed integrity check: {check}"));
    }
    Ok(())
}

pub fn resolve_default_http_listen(data_dir: &Path) -> String {
    if let Some(addr) = read_http_listen_marker(data_dir) {
        return addr;
    }
    if let Some(addr) = read_listen_from_lite_env(data_dir) {
        return addr;
    }
    if existing_plus_database(data_dir) {
        return DEFAULT_PLUS_HTTP_LISTEN.to_string();
    }
    if data_dir.join("lite.db").exists() {
        return "0.0.0.0:27777".to_string();
    }
    DEFAULT_PLUS_HTTP_LISTEN.to_string()
}

pub fn remember_http_listen(data_dir: &Path, listen: &str) -> Result<(), String> {
    let addr = normalize_http_listen_addr(listen)?;
    fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    fs::write(data_dir.join(HTTP_LISTEN_MARKER), format!("{addr}\n"))
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn existing_plus_database(data_dir: &Path) -> bool {
    let Ok(raw) = fs::read(data_dir.join("lite.db")) else {
        return false;
    };
    raw.windows(b"nodemgt_inbounds".len())
        .any(|w| w == b"nodemgt_inbounds")
        || raw
            .windows(b"client_firewall_intents".len())
            .any(|w| w == b"client_firewall_intents")
}

fn read_http_listen_marker(data_dir: &Path) -> Option<String> {
    for name in [HTTP_LISTEN_MARKER, LEGACY_HTTP_LISTEN_MARKER] {
        if let Ok(content) = fs::read_to_string(data_dir.join(name)) {
            if let Ok(addr) = normalize_http_listen_addr(&content) {
                return Some(addr);
            }
        }
    }
    None
}

fn read_listen_from_lite_env(data_dir: &Path) -> Option<String> {
    let content = fs::read_to_string(data_dir.join(LITE_ENV_FILE_NAME)).ok()?;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        if k.trim() == "LISTEN_PORT" {
            let port = v.trim().trim_matches(|c| c == '"' || c == '\'');
            if !port.is_empty() {
                return normalize_http_listen_addr(port).ok();
            }
        }
    }
    None
}

pub fn normalize_http_listen_addr(raw: &str) -> Result<String, String> {
    let mut s = raw.trim().to_string();
    if s.is_empty() {
        return Err("empty listen address".to_string());
    }
    if !s.contains(':') {
        s = format!("0.0.0.0:{s}");
    } else if s.starts_with(':') {
        s = format!("0.0.0.0{s}");
    }
    // Validate host:port syntax
    let (host, port_str) = if let Some(rest) = s.strip_prefix('[') {
        let (h, p) = rest
            .split_once("]:")
            .ok_or_else(|| format!("invalid listen address: {raw}"))?;
        (format!("[{h}]"), p)
    } else {
        let (h, p) = s
            .rsplit_once(':')
            .ok_or_else(|| format!("invalid listen address: {raw}"))?;
        (h.to_string(), p)
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port in listen address: {raw}"))?;
    let host_out = if host.is_empty() {
        "0.0.0.0".to_string()
    } else {
        host
    };
    Ok(format!("{host_out}:{port}"))
}

pub fn format_db_time(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
}

pub fn parse_db_time(raw: Option<String>) -> DateTime<Utc> {
    let Some(s) = raw else {
        return Utc.timestamp_opt(0, 0).unwrap();
    };
    parse_db_time_str(&s).unwrap_or_else(|| Utc.timestamp_opt(0, 0).unwrap())
}

pub fn parse_db_time_opt(raw: Option<String>) -> Option<DateTime<Utc>> {
    let s = raw?;
    if s.trim().is_empty() {
        return None;
    }
    parse_db_time_str(&s)
}

pub fn parse_db_time_str(s: &str) -> Option<DateTime<Utc>> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }
    // GORM SQLite datetime format: "2026-01-02 15:04:05.999999999+00:00" or "2026-01-02 15:04:05"
    for fmt in [
        "%Y-%m-%d %H:%M:%S%.f%:z",
        "%Y-%m-%d %H:%M:%S%.f%#z",
        "%Y-%m-%d %H:%M:%S%:z",
        "%Y-%m-%dT%H:%M:%S%.fZ",
    ] {
        if let Ok(dt) = DateTime::parse_from_str(trimmed, fmt) {
            return Some(dt.with_timezone(&Utc));
        }
    }
    for fmt in ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%d %H:%M:%S"] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, fmt) {
            return Some(Utc.from_utc_datetime(&naive));
        }
    }
    None
}
