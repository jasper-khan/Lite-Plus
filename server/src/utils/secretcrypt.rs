use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::RngCore;

use crate::utils::instancekey;

pub const PREFIX: &str = "enc:v1:";

pub fn encrypt(plaintext: &str) -> Result<String, String> {
    if plaintext.is_empty() {
        return Ok(String::new());
    }
    if plaintext.starts_with(PREFIX) {
        return Ok(plaintext.to_string());
    }
    let key = instancekey::load_or_create()?;
    encrypt_with_key(plaintext, &key)
}

pub fn encrypt_with_key(plaintext: &str, key: &[u8]) -> Result<String, String> {
    if plaintext.is_empty() {
        return Ok(String::new());
    }
    if plaintext.starts_with(PREFIX) {
        return Ok(plaintext.to_string());
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("cipher init: {e}"))?;
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from(nonce_bytes);
    let ct = cipher
        .encrypt(&nonce, plaintext.as_bytes())
        .map_err(|e| format!("encrypt failed: {e}"))?;
    let mut payload = Vec::with_capacity(12 + ct.len());
    payload.extend_from_slice(&nonce_bytes);
    payload.extend_from_slice(&ct);
    Ok(format!("{}{}", PREFIX, STANDARD.encode(payload)))
}

pub fn decrypt(stored: &str) -> Result<String, String> {
    if stored.is_empty() {
        return Ok(String::new());
    }
    let Some(rest) = stored.strip_prefix(PREFIX) else {
        return Ok(stored.to_string());
    };
    let key = instancekey::load()
        .map_err(|_| "instance key is required to decrypt secrets".to_string())?;
    decrypt_with_key(rest, &key)
}

pub fn decrypt_with_key(rest_b64: &str, key: &[u8]) -> Result<String, String> {
    let raw = STANDARD
        .decode(rest_b64)
        .map_err(|_| "secret is unreadable".to_string())?;
    if raw.len() < 12 {
        return Err("secret is unreadable".to_string());
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("cipher init: {e}"))?;
    let nonce_arr: [u8; 12] = raw[..12]
        .try_into()
        .map_err(|_| "invalid nonce".to_string())?;
    let nonce = Nonce::from(nonce_arr);
    let plain = cipher
        .decrypt(&nonce, &raw[12..])
        .map_err(|_| "secret is unreadable".to_string())?;
    String::from_utf8(plain).map_err(|_| "secret is not valid utf-8".to_string())
}
