use std::fs;
use std::io::Write;
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::RngCore;
use sha2::{Digest, Sha256};

const KEY_FILE_PATH: &str = "./data/secret.key";

pub fn encrypt_string(plaintext: &str) -> Result<String, String> {
    encrypt_with_key_path(Path::new(KEY_FILE_PATH), plaintext)
}

pub fn decrypt_string(ciphertext: &str) -> Result<String, String> {
    decrypt_with_key_path(Path::new(KEY_FILE_PATH), ciphertext)
}

pub fn encrypt_with_key_path(path: &Path, plaintext: &str) -> Result<String, String> {
    let key = load_or_create_key_at(path)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| format!("cipher: {e}"))?;
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let ct = cipher
        .encrypt(&Nonce::from(nonce_bytes), plaintext.as_bytes())
        .map_err(|e| format!("encrypt: {e}"))?;
    let mut payload = Vec::with_capacity(12 + ct.len());
    payload.extend_from_slice(&nonce_bytes);
    payload.extend_from_slice(&ct);
    Ok(STANDARD.encode(payload))
}

pub fn decrypt_with_key_path(path: &Path, ciphertext: &str) -> Result<String, String> {
    if ciphertext.trim().is_empty() {
        return Ok(String::new());
    }
    let key = load_or_create_key_at(path)?;
    let raw = STANDARD
        .decode(ciphertext)
        .map_err(|e| format!("decode: {e}"))?;
    if raw.len() < 12 {
        return Err("ciphertext too short".to_string());
    }
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| format!("cipher: {e}"))?;
    let nonce_arr: [u8; 12] = raw[..12]
        .try_into()
        .map_err(|_| "invalid nonce".to_string())?;
    let pt = cipher
        .decrypt(&Nonce::from(nonce_arr), &raw[12..])
        .map_err(|e| format!("decrypt: {e}"))?;
    String::from_utf8(pt).map_err(|e| format!("utf8: {e}"))
}

fn load_or_create_key_at(path: &Path) -> Result<Vec<u8>, String> {
    if let Ok(env) = std::env::var("LITE_SECRET_KEY") {
        if !env.trim().is_empty() {
            return normalize_key(env.trim());
        }
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    match fs::read_to_string(path) {
        Ok(data) => return normalize_key(data.trim()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.to_string()),
    }
    let mut key = vec![0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);
    let encoded = STANDARD.encode(&key);
    write_key_file_0600(path, encoded.as_bytes()).map_err(|e| e.to_string())?;
    Ok(key)
}

fn write_key_file_0600(path: &Path, data: &[u8]) -> Result<(), std::io::Error> {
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

fn normalize_key(input: &str) -> Result<Vec<u8>, String> {
    if let Ok(decoded) = STANDARD.decode(input) {
        if decoded.len() == 32 {
            return Ok(decoded);
        }
    }
    if input.len() >= 16 {
        let sum = Sha256::digest(input.as_bytes());
        return Ok(sum.to_vec());
    }
    Err("invalid secret key length".to_string())
}
