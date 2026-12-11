use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::RngCore;

pub const FILE_NAME: &str = "lite-instance.key";
pub const KEY_LEN: usize = 32;

#[derive(Default)]
struct Cache {
    path: String,
    key: Vec<u8>,
}

fn cache() -> &'static Mutex<Cache> {
    static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(Cache::default()))
}

pub fn key_path() -> PathBuf {
    if let Ok(env) = std::env::var("LITE_INSTANCE_KEY_FILE") {
        let trimmed = env.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    PathBuf::from("./data").join(FILE_NAME)
}

pub fn reload() {
    let mut guard = cache().lock().unwrap();
    guard.path.clear();
    guard.key.clear();
}

pub fn decode_encoded(encoded: &str) -> Result<Vec<u8>, String> {
    let trimmed = encoded.trim();
    let decoded = STANDARD
        .decode(trimmed)
        .map_err(|_| "invalid instance key encoding".to_string())?;
    if decoded.len() != KEY_LEN {
        return Err(format!("invalid instance key length: {}", decoded.len()));
    }
    Ok(decoded)
}

pub fn read_encoded_from(path: &Path) -> Result<String, std::io::Error> {
    let content = fs::read_to_string(path)?;
    let trimmed = content.trim().to_string();
    decode_encoded(&trimmed)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(trimmed)
}

pub fn read_encoded() -> Result<String, std::io::Error> {
    read_encoded_from(&key_path())
}

pub fn write_encoded_to(path: &Path, encoded: &str) -> Result<(), String> {
    decode_encoded(encoded)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create instance key dir: {e}"))?;
    }
    write_file_0600(path, format!("{}\n", encoded.trim()).as_bytes())
        .map_err(|e| format!("write instance key: {e}"))?;
    reload();
    Ok(())
}

pub fn write_encoded(encoded: &str) -> Result<(), String> {
    write_encoded_to(&key_path(), encoded)
}

pub fn load() -> Result<Vec<u8>, String> {
    let path = key_path();
    let path_str = path.to_string_lossy().to_string();
    {
        let guard = cache().lock().unwrap();
        if guard.path == path_str && guard.key.len() == KEY_LEN {
            return Ok(guard.key.clone());
        }
    }
    let raw = fs::read_to_string(&path).map_err(|e| format!("read instance key: {e}"))?;
    let decoded = decode_encoded(&raw)?;
    let mut guard = cache().lock().unwrap();
    guard.path = path_str;
    guard.key = decoded.clone();
    Ok(decoded)
}

pub fn load_or_create() -> Result<Vec<u8>, String> {
    let path = key_path();
    let path_str = path.to_string_lossy().to_string();
    let mut guard = cache().lock().unwrap();
    if guard.path == path_str && guard.key.len() == KEY_LEN {
        return Ok(guard.key.clone());
    }
    match fs::read_to_string(&path) {
        Ok(raw) => {
            let decoded = decode_encoded(&raw)?;
            guard.path = path_str;
            guard.key = decoded.clone();
            return Ok(decoded);
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(format!("read instance key: {err}")),
    }

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create instance key dir: {e}"))?;
    }
    let mut key = vec![0u8; KEY_LEN];
    rand::thread_rng().fill_bytes(&mut key);
    let encoded = format!("{}\n", STANDARD.encode(&key));
    match create_new_0600(&path, encoded.as_bytes()) {
        Ok(()) => {
            guard.path = path_str;
            guard.key = key.clone();
            Ok(key)
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let raw = fs::read_to_string(&path).map_err(|e| format!("read instance key: {e}"))?;
            let decoded = decode_encoded(&raw)?;
            guard.path = path_str;
            guard.key = decoded.clone();
            Ok(decoded)
        }
        Err(err) => Err(format!("create instance key: {err}")),
    }
}

fn create_new_0600(path: &Path, data: &[u8]) -> Result<(), std::io::Error> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

fn write_file_0600(path: &Path, data: &[u8]) -> Result<(), std::io::Error> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let base_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(FILE_NAME);
    let tmp_path = parent.join(format!(
        ".{base_name}.{}.tmp",
        uuid::Uuid::new_v4().simple()
    ));

    let write_tmp = (|| -> Result<(), std::io::Error> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    })();

    if let Err(err) = write_tmp {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if fs::rename(&tmp_path, path).is_ok() {
        return Ok(());
    }
    let _ = fs::remove_file(&tmp_path);

    // Fallback for bind-mounted files or platforms where rename over existing target fails.
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
