use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{DateTime, Utc};
use ciborium::Value as CborValue;
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use p256::ecdsa::{
    signature::Verifier as _, DerSignature as P256DerSignature, VerifyingKey as P256VerifyingKey,
};
use p384::ecdsa::{DerSignature as P384DerSignature, VerifyingKey as P384VerifyingKey};
use p521::ecdsa::{Signature as P521Signature, VerifyingKey as P521VerifyingKey};
use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaVerifyingKey};
use rsa::pss::{Signature as PssSignature, VerifyingKey as PssVerifyingKey};
use rsa::{BigUint, RsaPublicKey};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::database::accounts::AccountService;
use crate::database::config::{self, ConfigStore};
use crate::database::dbcore::{format_db_time, parse_db_time, parse_db_time_opt, DbCore};
use crate::database::models::PasskeyCredential;
use crate::utils::{random, requestscheme};

const CEREMONY_TTL: Duration = Duration::from_secs(300);
const CEREMONY_MAX_ITEMS: usize = 256;

pub const ERR_CEREMONY_NOT_FOUND: &str = "passkey ceremony not found";
pub const ERR_LAST_LOGIN_METHOD: &str = "cannot remove the last available sign-in method";
pub const ERR_PASSKEY_NOT_FOUND: &str = "passkey not found";
pub const ERR_PASSKEY_NAME: &str = "passkey name is required";
pub const ERR_NO_PASSKEYS: &str = "no passkeys on this account";
pub const ERR_CONFIRM_NOT_FOUND: &str = "passkey confirmation expired";
pub const ERR_ASSERTION_MISMATCH: &str = "passkey does not belong to this account";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CeremonyKind {
    Register,
    Login,
    Confirm,
}

#[derive(Debug, Clone)]
pub struct Ceremony {
    pub id: String,
    pub kind: CeremonyKind,
    pub user_uuid: String,
    pub name: String,
    pub challenge: String,
    pub rp_id: String,
    pub allowed_origins: Vec<String>,
    pub expires: Instant,
}

#[derive(Debug, Clone)]
pub struct ConfirmGrant {
    pub id: String,
    pub user_uuid: String,
    pub expires: Instant,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeySummary {
    pub id: String,
    pub name: String,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub aaguid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredCredential {
    pub id: String,
    pub public_key_cose: String,
    pub sign_count: u32,
    pub aaguid: String,
    #[serde(default)]
    pub backup_eligible: bool,
    #[serde(default)]
    pub backup_state: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct GoCredentialFlags {
    #[serde(rename = "userPresent", alias = "UserPresent", default)]
    user_present: bool,
    #[serde(rename = "userVerified", alias = "UserVerified", default)]
    user_verified: bool,
    #[serde(rename = "backupEligible", alias = "BackupEligible", default)]
    backup_eligible: bool,
    #[serde(rename = "backupState", alias = "BackupState", default)]
    backup_state: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct GoAuthenticator {
    #[serde(
        rename = "AAGUID",
        alias = "aaguid",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    aaguid: Option<String>,
    #[serde(rename = "signCount", alias = "SignCount", default)]
    sign_count: u32,
    #[serde(rename = "cloneWarning", alias = "CloneWarning", default)]
    clone_warning: bool,
    #[serde(
        rename = "attachment",
        alias = "Attachment",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    attachment: String,
}

/// Drop-in compatible JSON layout with Go `github.com/go-webauthn/webauthn@v0.18.2` `webauthn.Credential`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct GoWebAuthnCredential {
    #[serde(rename = "id", alias = "ID")]
    id: String,
    #[serde(rename = "publicKey", alias = "PublicKey")]
    public_key: String,
    #[serde(
        rename = "attestationType",
        alias = "AttestationType",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    attestation_type: String,
    #[serde(
        rename = "attestationFormat",
        alias = "AttestationFormat",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    attestation_format: String,
    #[serde(
        rename = "transport",
        alias = "Transport",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    transport: Option<Vec<String>>,
    #[serde(rename = "flags", alias = "Flags", default)]
    flags: GoCredentialFlags,
    #[serde(rename = "authenticator", alias = "Authenticator", default)]
    authenticator: GoAuthenticator,
    #[serde(
        rename = "attestation",
        alias = "Attestation",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    attestation: Option<Value>,
    #[serde(
        rename = "extensions",
        alias = "Extensions",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    extensions: Option<Value>,
}

pub fn encode_stored_credential(cred: &StoredCredential) -> Result<Vec<u8>, String> {
    let raw_id = decode_b64url(&cred.id)?;
    let raw_pk = decode_b64url(&cred.public_key_cose)?;
    let aaguid_bytes = if cred.aaguid.is_empty() {
        vec![0u8; 16]
    } else if let Ok(u) = uuid::Uuid::parse_str(&cred.aaguid) {
        u.as_bytes().to_vec()
    } else {
        vec![0u8; 16]
    };
    let go_cred = GoWebAuthnCredential {
        id: STANDARD.encode(&raw_id),
        public_key: STANDARD.encode(&raw_pk),
        attestation_type: "none".to_string(),
        attestation_format: "none".to_string(),
        transport: None,
        flags: GoCredentialFlags {
            user_present: true,
            user_verified: true,
            backup_eligible: cred.backup_eligible,
            backup_state: cred.backup_state,
        },
        authenticator: GoAuthenticator {
            aaguid: Some(STANDARD.encode(&aaguid_bytes)),
            sign_count: cred.sign_count,
            clone_warning: false,
            attachment: String::new(),
        },
        attestation: Some(json!({})),
        extensions: None,
    };
    serde_json::to_vec(&go_cred).map_err(|e| e.to_string())
}

fn encode_updated_credential(existing_raw: Option<&[u8]>, cred: &StoredCredential) -> Result<Vec<u8>, String> {
    if let Some(raw) = existing_raw {
        if let Ok(mut go_cred) = serde_json::from_slice::<GoWebAuthnCredential>(raw) {
            go_cred.authenticator.sign_count = cred.sign_count;
            go_cred.flags.backup_eligible = cred.backup_eligible;
            go_cred.flags.backup_state = cred.backup_state;
            return serde_json::to_vec(&go_cred).map_err(|e| e.to_string());
        }
    }
    encode_stored_credential(cred)
}

pub fn decode_stored_credential(data: &[u8]) -> Result<StoredCredential, String> {
    if let Ok(go_cred) = serde_json::from_slice::<GoWebAuthnCredential>(data) {
        let raw_id = decode_b64_any(&go_cred.id)?;
        let raw_pk = decode_b64_any(&go_cred.public_key)?;
        let aaguid = go_cred
            .authenticator
            .aaguid
            .as_deref()
            .filter(|s| !s.is_empty())
            .and_then(|s| {
                if let Ok(u) = uuid::Uuid::parse_str(s) {
                    return (!u.is_nil()).then(|| u.to_string());
                }
                let bytes = decode_b64_any(s).ok()?;
                let u = uuid::Uuid::from_slice(&bytes).ok()?;
                (!u.is_nil()).then(|| u.to_string())
            })
            .unwrap_or_default();
        return Ok(StoredCredential {
            id: URL_SAFE_NO_PAD.encode(&raw_id),
            public_key_cose: URL_SAFE_NO_PAD.encode(&raw_pk),
            sign_count: go_cred.authenticator.sign_count,
            aaguid,
            backup_eligible: go_cred.flags.backup_eligible,
            backup_state: go_cred.flags.backup_state,
        });
    }
    serde_json::from_slice::<StoredCredential>(data)
        .map_err(|_| "corrupt stored passkey credential".to_string())
}

fn decode_b64_any(s: &str) -> Result<Vec<u8>, String> {
    let trimmed = s.trim();
    STANDARD
        .decode(trimmed)
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed.trim_end_matches('=')))
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed.trim_end_matches('=')))
        .map_err(|_| "invalid base64 encoding".to_string())
}

#[derive(Debug, Clone, Copy)]
pub struct SignInAvailability {
    pub password_disabled: bool,
    pub has_password: bool,
    pub oauth_enabled: bool,
    pub sso_bound: bool,
    pub passkey_count: usize,
}

impl SignInAvailability {
    pub fn remaining(&self) -> usize {
        let mut count = 0;
        if !self.password_disabled && self.has_password {
            count += 1;
        }
        if self.oauth_enabled && self.sso_bound {
            count += 1;
        }
        if self.passkey_count > 0 {
            count += 1;
        }
        count
    }
}

pub struct PasskeyManager {
    ceremonies: Mutex<HashMap<String, Ceremony>>,
    confirm_grants: Mutex<HashMap<String, ConfirmGrant>>,
}

impl PasskeyManager {
    pub fn new() -> Self {
        Self {
            ceremonies: Mutex::new(HashMap::new()),
            confirm_grants: Mutex::new(HashMap::new()),
        }
    }

    pub fn put_ceremony(
        &self,
        kind: CeremonyKind,
        user_uuid: &str,
        name: &str,
        challenge: String,
        rp_id: String,
        allowed_origins: Vec<String>,
    ) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        let now = Instant::now();
        let mut map = self.ceremonies.lock().unwrap();
        map.retain(|_, c| c.expires > now);
        while map.len() >= CEREMONY_MAX_ITEMS {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, c)| c.expires)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            } else {
                break;
            }
        }
        map.insert(
            id.clone(),
            Ceremony {
                id: id.clone(),
                kind,
                user_uuid: user_uuid.to_string(),
                name: name.to_string(),
                challenge,
                rp_id,
                allowed_origins,
                expires: now + CEREMONY_TTL,
            },
        );
        id
    }

    pub fn take_ceremony(&self, id: &str, kind: CeremonyKind) -> Result<Ceremony, String> {
        let mut map = self.ceremonies.lock().unwrap();
        let Some(item) = map.remove(id) else {
            return Err(ERR_CEREMONY_NOT_FOUND.to_string());
        };
        if item.kind != kind || item.expires <= Instant::now() {
            return Err(ERR_CEREMONY_NOT_FOUND.to_string());
        }
        Ok(item)
    }

    pub fn put_confirm_grant(&self, user_uuid: &str) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        let now = Instant::now();
        let mut map = self.confirm_grants.lock().unwrap();
        map.retain(|_, g| g.expires > now);
        map.insert(
            id.clone(),
            ConfirmGrant {
                id: id.clone(),
                user_uuid: user_uuid.to_string(),
                expires: now + CEREMONY_TTL,
            },
        );
        id
    }

    pub fn take_confirm_grant(&self, id: &str) -> Result<ConfirmGrant, String> {
        let mut map = self.confirm_grants.lock().unwrap();
        let Some(item) = map.remove(id) else {
            return Err(ERR_CONFIRM_NOT_FOUND.to_string());
        };
        if item.expires <= Instant::now() {
            return Err(ERR_CONFIRM_NOT_FOUND.to_string());
        }
        Ok(item)
    }

    pub fn rp_config(
        &self,
        cfg: &ConfigStore,
        headers: &HeaderMap,
        peer: Option<SocketAddr>,
    ) -> (String, String, Vec<String>) {
        let raw_host = requestscheme::request_host(headers);
        let (mut host, port) = split_host_port(&raw_host);
        if let Ok(ip) = host.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() {
            if ip.is_loopback() {
                host = "localhost".to_string();
            }
        }
        let sitename = {
            let s = cfg.get_string_no_write(config::SITENAME_KEY, config::DEFAULT_SITENAME);
            if s.trim().is_empty() {
                config::DEFAULT_SITENAME.to_string()
            } else {
                s
            }
        };
        let scheme = requestscheme::scheme(headers, peer, false);
        let mut origins = vec![format!("{scheme}://{raw_host}")];
        if host == "localhost" && !port.is_empty() {
            let o1 = format!("{scheme}://localhost:{port}");
            let o2 = format!("{scheme}://127.0.0.1:{port}");
            if !origins.contains(&o1) {
                origins.push(o1);
            }
            if !origins.contains(&o2) {
                origins.push(o2);
            }
        }
        (sitename, host, origins)
    }

    pub fn begin_discoverable_login(
        &self,
        cfg: &ConfigStore,
        headers: &HeaderMap,
        peer: Option<SocketAddr>,
    ) -> (String, Value) {
        let (_rp_name, rp_id, origins) = self.rp_config(cfg, headers, peer);
        let challenge = URL_SAFE_NO_PAD.encode(random::random_bytes(32));
        let ceremony_id =
            self.put_ceremony(CeremonyKind::Login, "", "", challenge.clone(), rp_id.clone(), origins);
        let public_key = json!({
            "challenge": challenge,
            "timeout": 60000,
            "rpId": rp_id,
            "userVerification": "required",
        });
        (ceremony_id, public_key)
    }

    pub fn begin_registration(
        &self,
        db: &DbCore,
        accounts: &AccountService,
        cfg: &ConfigStore,
        headers: &HeaderMap,
        peer: Option<SocketAddr>,
        user_uuid: &str,
        name: &str,
        prefer: &str,
    ) -> Result<(String, Value), String> {
        let user = accounts
            .get_user_by_uuid(user_uuid)
            .map_err(|e| e.to_string())?;
        let existing = list_credentials(db, user_uuid)?;
        let (rp_name, rp_id, origins) = self.rp_config(cfg, headers, peer);
        let challenge = URL_SAFE_NO_PAD.encode(random::random_bytes(32));
        let user_handle = URL_SAFE_NO_PAD.encode(user_handle_bytes(&user.uuid));

        let exclude: Vec<Value> = existing
            .iter()
            .map(|c| {
                json!({
                    "type": "public-key",
                    "id": c.credential_id,
                })
            })
            .collect();

        let mut selection = serde_json::Map::new();
        selection.insert("residentKey".into(), json!("required"));
        selection.insert("requireResidentKey".into(), json!(true));
        selection.insert("userVerification".into(), json!("required"));

        let mut public_key = serde_json::Map::new();
        public_key.insert("rp".into(), json!({"name": rp_name, "id": rp_id}));
        public_key.insert(
            "user".into(),
            json!({
                "id": user_handle,
                "name": user.username,
                "displayName": user.username,
            }),
        );
        public_key.insert("challenge".into(), json!(challenge));
        public_key.insert(
            "pubKeyCredParams".into(),
            json!([
                {"type": "public-key", "alg": -7},
                {"type": "public-key", "alg": -35},
                {"type": "public-key", "alg": -36},
                {"type": "public-key", "alg": -257},
                {"type": "public-key", "alg": -258},
                {"type": "public-key", "alg": -259},
                {"type": "public-key", "alg": -37},
                {"type": "public-key", "alg": -38},
                {"type": "public-key", "alg": -39},
                {"type": "public-key", "alg": -8},
            ]),
        );
        public_key.insert("timeout".into(), json!(60000));
        public_key.insert("attestation".into(), json!("none"));
        if !exclude.is_empty() {
            public_key.insert("excludeCredentials".into(), Value::Array(exclude));
        }

        if prefer.trim() != "password-manager" {
            selection.insert("authenticatorAttachment".into(), json!("platform"));
            public_key.insert("hints".into(), json!(["client-device"]));
        }
        public_key.insert("authenticatorSelection".into(), Value::Object(selection));

        let ceremony_id = self.put_ceremony(
            CeremonyKind::Register,
            user_uuid,
            name,
            challenge,
            rp_id,
            origins,
        );
        Ok((ceremony_id, Value::Object(public_key)))
    }

    pub fn finish_registration(
        &self,
        db: &DbCore,
        user_uuid: &str,
        ceremony_id: &str,
        credential: &Value,
        user_agent: &str,
    ) -> Result<PasskeySummary, String> {
        let ceremony = self.take_ceremony(ceremony_id, CeremonyKind::Register)?;
        if ceremony.user_uuid != user_uuid {
            return Err("Passkey registration does not belong to this account".to_string());
        }
        let verified = verify_registration_response(&ceremony, credential)?;
        save_credential(db, user_uuid, &ceremony.rp_id, &ceremony.name, user_agent, &verified)
    }

    pub fn begin_user_assertion(
        &self,
        db: &DbCore,
        cfg: &ConfigStore,
        headers: &HeaderMap,
        peer: Option<SocketAddr>,
        user_uuid: &str,
    ) -> Result<(String, Value), String> {
        let creds = list_credentials(db, user_uuid)?;
        if creds.is_empty() {
            return Err(ERR_NO_PASSKEYS.to_string());
        }
        let (_rp_name, rp_id, origins) = self.rp_config(cfg, headers, peer);
        let challenge = URL_SAFE_NO_PAD.encode(random::random_bytes(32));
        let allow: Vec<Value> = creds
            .iter()
            .map(|c| json!({"type": "public-key", "id": c.credential_id}))
            .collect();
        let ceremony_id = self.put_ceremony(
            CeremonyKind::Confirm,
            user_uuid,
            "",
            challenge.clone(),
            rp_id.clone(),
            origins,
        );
        let public_key = json!({
            "challenge": challenge,
            "timeout": 60000,
            "rpId": rp_id,
            "allowCredentials": allow,
            "userVerification": "required",
        });
        Ok((ceremony_id, public_key))
    }

    pub fn finish_user_assertion(
        &self,
        db: &DbCore,
        _accounts: &AccountService,
        _cfg: &ConfigStore,
        _headers: &HeaderMap,
        _peer: Option<SocketAddr>,
        user_uuid: &str,
        ceremony_id: &str,
        credential: &Value,
    ) -> Result<(), String> {
        if user_uuid.is_empty() || ceremony_id.is_empty() || credential.is_null() {
            return Err(ERR_CONFIRM_NOT_FOUND.to_string());
        }
        let ceremony = self
            .take_ceremony(ceremony_id, CeremonyKind::Confirm)
            .map_err(|_| ERR_CONFIRM_NOT_FOUND.to_string())?;
        if ceremony.user_uuid != user_uuid {
            return Err(ERR_ASSERTION_MISMATCH.to_string());
        }
        let (matched_user_uuid, updated) =
            verify_assertion_response(db, &ceremony, Some(user_uuid), credential)?;
        if matched_user_uuid != user_uuid {
            return Err(ERR_ASSERTION_MISMATCH.to_string());
        }
        update_credential(db, user_uuid, &ceremony.rp_id, &updated)
    }

    pub fn finish_login_assertion(
        &self,
        db: &DbCore,
        ceremony_id: &str,
        credential: &Value,
    ) -> Result<String, String> {
        let ceremony = self
            .take_ceremony(ceremony_id, CeremonyKind::Login)
            .map_err(|_| "Passkey login expired".to_string())?;
        let (user_uuid, updated) = verify_assertion_response(db, &ceremony, None, credential)?;
        update_credential(db, &user_uuid, &ceremony.rp_id, &updated)?;
        Ok(user_uuid)
    }
}

pub fn user_handle_bytes(user_uuid: &str) -> Vec<u8> {
    if let Ok(parsed) = uuid::Uuid::parse_str(user_uuid) {
        parsed.as_bytes().to_vec()
    } else {
        user_uuid.as_bytes().to_vec()
    }
}

pub fn user_uuid_from_handle(handle: &[u8]) -> String {
    if handle.len() == 16 {
        if let Ok(u) = uuid::Uuid::from_slice(handle) {
            return u.to_string();
        }
    }
    String::from_utf8_lossy(handle).to_string()
}

pub fn list_credentials(db: &DbCore, user_uuid: &str) -> Result<Vec<PasskeyCredential>, String> {
    db.with_conn(|conn| {
        let mut st = conn.prepare(
            "SELECT id, user_uuid, rp_id, credential_id, name, credential_data, aa_guid, created_at, last_used_at, creation_user_agent
             FROM passkey_credentials WHERE user_uuid = ?1 ORDER BY created_at ASC",
        )?;
        let rows = st.query_map(params![user_uuid], row_to_passkey)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    })
}

pub fn summaries(db: &DbCore, user_uuid: &str) -> Result<Vec<PasskeySummary>, String> {
    let rows = list_credentials(db, user_uuid)?;
    Ok(rows
        .into_iter()
        .map(|r| PasskeySummary {
            id: r.id,
            name: r.name,
            created_at: r.created_at,
            last_used_at: r.last_used_at,
            aaguid: r.aaguid,
        })
        .collect())
}

pub fn save_credential(
    db: &DbCore,
    user_uuid: &str,
    rp_id: &str,
    name: &str,
    user_agent: &str,
    cred: &StoredCredential,
) -> Result<PasskeySummary, String> {
    let payload = encode_stored_credential(cred)?;
    let id = uuid::Uuid::new_v4().to_string();
    let now = Utc::now();
    let now_str = format_db_time(now);
    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO passkey_credentials (id, user_uuid, rp_id, credential_id, name, credential_data, aa_guid, created_at, last_used_at, creation_user_agent)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9)",
            params![id, user_uuid, rp_id, cred.id, name, payload, cred.aaguid, now_str, user_agent],
        )?;
        Ok(())
    })?;
    Ok(PasskeySummary {
        id,
        name: name.to_string(),
        created_at: now,
        last_used_at: None,
        aaguid: cred.aaguid.clone(),
    })
}

pub fn update_credential(
    db: &DbCore,
    user_uuid: &str,
    rp_id: &str,
    cred: &StoredCredential,
) -> Result<(), String> {
    let existing: Option<Vec<u8>> = db.with_conn(|conn| {
        conn.query_row(
            "SELECT credential_data FROM passkey_credentials WHERE user_uuid = ?1 AND rp_id = ?2 AND credential_id = ?3 LIMIT 1",
            params![user_uuid, rp_id, cred.id],
            |r| r.get(0),
        )
        .optional()
    })?;
    let payload = encode_updated_credential(existing.as_deref(), cred)?;
    let now = format_db_time(Utc::now());
    db.with_conn(|conn| {
        conn.execute(
            "UPDATE passkey_credentials SET credential_data = ?1, last_used_at = ?2 WHERE user_uuid = ?3 AND rp_id = ?4 AND credential_id = ?5",
            params![payload, now, user_uuid, rp_id, cred.id],
        )?;
        Ok(())
    })
}

pub fn rename_credential(db: &DbCore, user_uuid: &str, id: &str, name: &str) -> Result<(), String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(ERR_PASSKEY_NAME.to_string());
    }
    let affected = db.with_conn(|conn| {
        conn.execute(
            "UPDATE passkey_credentials SET name = ?1 WHERE id = ?2 AND user_uuid = ?3",
            params![trimmed, id, user_uuid],
        )
    })?;
    if affected == 0 {
        return Err(ERR_PASSKEY_NOT_FOUND.to_string());
    }
    Ok(())
}

pub fn delete_credential(
    db: &DbCore,
    accounts: &AccountService,
    cfg: &ConfigStore,
    user_uuid: &str,
    id: &str,
) -> Result<(), String> {
    let exists: Option<String> = db.with_conn(|conn| {
        conn.query_row(
            "SELECT id FROM passkey_credentials WHERE id = ?1 AND user_uuid = ?2",
            params![id, user_uuid],
            |r| r.get(0),
        )
        .optional()
    })?;
    if exists.is_none() {
        return Err(ERR_PASSKEY_NOT_FOUND.to_string());
    }
    let mut avail = current_sign_in_availability(db, accounts, cfg, user_uuid)?;
    if avail.passkey_count == 0 {
        return Err(ERR_LAST_LOGIN_METHOD.to_string());
    }
    avail.passkey_count -= 1;
    if avail.remaining() == 0 {
        return Err(ERR_LAST_LOGIN_METHOD.to_string());
    }
    db.with_conn(|conn| {
        conn.execute(
            "DELETE FROM passkey_credentials WHERE id = ?1 AND user_uuid = ?2",
            params![id, user_uuid],
        )?;
        Ok(())
    })
}

pub fn current_sign_in_availability(
    db: &DbCore,
    accounts: &AccountService,
    cfg: &ConfigStore,
    user_uuid: &str,
) -> Result<SignInAvailability, String> {
    let user = accounts
        .get_user_by_uuid(user_uuid)
        .map_err(|e| e.to_string())?;
    let count: i64 = db.with_conn(|conn| {
        conn.query_row(
            "SELECT COUNT(*) FROM passkey_credentials WHERE user_uuid = ?1",
            params![user_uuid],
            |r| r.get(0),
        )
    })?;
    let password_disabled = cfg.get_bool_no_write(config::DISABLE_PASSWORD_LOGIN_KEY, false);
    let oauth_enabled = cfg.get_bool_no_write(config::OAUTH_ENABLED_KEY, false);
    Ok(SignInAvailability {
        password_disabled,
        has_password: !user.passwd.trim().is_empty(),
        oauth_enabled,
        sso_bound: !user.sso_id.trim().is_empty(),
        passkey_count: count.max(0) as usize,
    })
}

// --- Pure-Rust WebAuthn L2 Verification (ES256, EdDSA, RS256) ---

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(default, rename = "crossOrigin")]
    cross_origin: bool,
}

fn verify_client_data(
    ceremony: &Ceremony,
    expected_type: &str,
    client_data_b64: &str,
) -> Result<Vec<u8>, String> {
    let raw = decode_b64url(client_data_b64)?;
    let parsed: ClientData =
        serde_json::from_slice(&raw).map_err(|_| "invalid clientDataJSON".to_string())?;
    if parsed.kind != expected_type {
        return Err("clientDataJSON type mismatch".to_string());
    }
    if parsed.challenge != ceremony.challenge {
        return Err("challenge mismatch".to_string());
    }
    if parsed.cross_origin {
        return Err("cross-origin passkey ceremonies are not allowed".to_string());
    }
    if !ceremony
        .allowed_origins
        .iter()
        .any(|o| o.eq_ignore_ascii_case(&parsed.origin))
    {
        return Err("origin mismatch".to_string());
    }
    Ok(raw)
}

fn verify_registration_response(
    ceremony: &Ceremony,
    credential: &Value,
) -> Result<StoredCredential, String> {
    let resp = credential
        .get("response")
        .and_then(Value::as_object)
        .ok_or_else(|| "missing response".to_string())?;
    let client_data_b64 = resp
        .get("clientDataJSON")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing clientDataJSON".to_string())?;
    let att_b64 = resp
        .get("attestationObject")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing attestationObject".to_string())?;

    let _ = verify_client_data(ceremony, "webauthn.create", client_data_b64)?;

    let att_bytes = decode_b64url(att_b64)?;
    let att_val: CborValue = ciborium::from_reader(att_bytes.as_slice())
        .map_err(|_| "invalid attestationObject CBOR".to_string())?;
    let auth_data = cbor_map_bytes(&att_val, "authData")
        .ok_or_else(|| "missing authData in attestationObject".to_string())?;

    if auth_data.len() < 37 + 18 {
        return Err("authData too short".to_string());
    }
    let expected_rp_hash = Sha256::digest(ceremony.rp_id.as_bytes());
    if auth_data[..32] != expected_rp_hash[..] {
        return Err("rpIdHash mismatch".to_string());
    }
    let flags = auth_data[32];
    if (flags & 0x01) == 0 || (flags & 0x04) == 0 || (flags & 0x40) == 0 {
        return Err("authenticator flags missing UP/UV/AT".to_string());
    }
    let sign_count = u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    let aaguid_bytes = &auth_data[37..53];
    let cred_id_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    let cred_id_end = 55 + cred_id_len;
    if auth_data.len() <= cred_id_end {
        return Err("authData truncated before public key".to_string());
    }
    let cred_id = &auth_data[55..cred_id_end];
    let cose_bytes = &auth_data[cred_id_end..];
    // Validate COSE key parses cleanly and is a supported algorithm
    parse_cose_key(cose_bytes)?;

    let aaguid = uuid::Uuid::from_slice(aaguid_bytes)
        .ok()
        .filter(|u| !u.is_nil())
        .map(|u| u.to_string())
        .unwrap_or_default();

    Ok(StoredCredential {
        id: URL_SAFE_NO_PAD.encode(cred_id),
        public_key_cose: URL_SAFE_NO_PAD.encode(cose_bytes),
        sign_count,
        aaguid,
        backup_eligible: (flags & 0x08) != 0,
        backup_state: (flags & 0x10) != 0,
    })
}

fn verify_assertion_response(
    db: &DbCore,
    ceremony: &Ceremony,
    expected_user_uuid: Option<&str>,
    credential: &Value,
) -> Result<(String, StoredCredential), String> {
    let raw_id = credential
        .get("rawId")
        .or_else(|| credential.get("id"))
        .and_then(Value::as_str)
        .ok_or_else(|| "missing credential id".to_string())?;
    let resp = credential
        .get("response")
        .and_then(Value::as_object)
        .ok_or_else(|| "missing response".to_string())?;
    let client_data_b64 = resp
        .get("clientDataJSON")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing clientDataJSON".to_string())?;
    let auth_data_b64 = resp
        .get("authenticatorData")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing authenticatorData".to_string())?;
    let sig_b64 = resp
        .get("signature")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing signature".to_string())?;

    let client_data_raw = verify_client_data(ceremony, "webauthn.get", client_data_b64)?;
    let auth_data = decode_b64url(auth_data_b64)?;
    let sig_bytes = decode_b64url(sig_b64)?;

    if auth_data.len() < 37 {
        return Err("authenticatorData too short".to_string());
    }
    let expected_rp_hash = Sha256::digest(ceremony.rp_id.as_bytes());
    if auth_data[..32] != expected_rp_hash[..] {
        return Err("rpIdHash mismatch".to_string());
    }
    let flags = auth_data[32];
    if (flags & 0x01) == 0 || (flags & 0x04) == 0 {
        return Err("authenticator flags missing UP/UV".to_string());
    }
    let new_sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);

    // Normalize credential id to unpadded base64url
    let cred_id_bytes = decode_b64url(raw_id)?;
    let normalized_cred_id = URL_SAFE_NO_PAD.encode(&cred_id_bytes);

    let row: PasskeyCredential = db
        .with_conn(|conn| {
            conn.query_row(
                "SELECT id, user_uuid, rp_id, credential_id, name, credential_data, aa_guid, created_at, last_used_at, creation_user_agent
                 FROM passkey_credentials WHERE rp_id = ?1 AND credential_id = ?2 LIMIT 1",
                params![ceremony.rp_id, normalized_cred_id],
                row_to_passkey,
            )
            .optional()
        })?
        .ok_or_else(|| ERR_PASSKEY_NOT_FOUND.to_string())?;

    if row.rp_id != ceremony.rp_id {
        return Err(ERR_ASSERTION_MISMATCH.to_string());
    }

    if let Some(expected_uid) = expected_user_uuid {
        if row.user_uuid != expected_uid {
            return Err(ERR_ASSERTION_MISMATCH.to_string());
        }
    } else if let Some(handle_b64) = resp.get("userHandle").and_then(Value::as_str) {
        if !handle_b64.is_empty() {
            if let Ok(handle_bytes) = decode_b64url(handle_b64) {
                let handle_uid = user_uuid_from_handle(&handle_bytes);
                if handle_uid != row.user_uuid {
                    return Err(ERR_ASSERTION_MISMATCH.to_string());
                }
            }
        }
    }

    let mut stored = decode_stored_credential(&row.credential_data)?;
    // WebAuthn L2 §7.2 Step 21: reject non-advancing counter whenever either stored or new count > 0
    if (stored.sign_count > 0 || new_sign_count > 0) && new_sign_count <= stored.sign_count {
        return Err("authenticator sign count did not advance".to_string());
    }

    let cose_bytes = decode_b64url(&stored.public_key_cose)?;
    let pub_key = parse_cose_key(&cose_bytes)?;
    let client_hash = Sha256::digest(&client_data_raw);
    let mut signed_data = Vec::with_capacity(auth_data.len() + 32);
    signed_data.extend_from_slice(&auth_data);
    signed_data.extend_from_slice(&client_hash);

    verify_cose_signature(&pub_key, &signed_data, &sig_bytes)?;

    if new_sign_count > stored.sign_count {
        stored.sign_count = new_sign_count;
    }
    stored.backup_eligible = (flags & 0x08) != 0;
    stored.backup_state = (flags & 0x10) != 0;
    Ok((row.user_uuid, stored))
}

enum CosePublicKey {
    Es256(P256VerifyingKey),
    Es384(P384VerifyingKey),
    Es512(P521VerifyingKey),
    Ed25519(EdVerifyingKey),
    Rs256(RsaVerifyingKey<Sha256>),
    Rs384(RsaVerifyingKey<Sha384>),
    Rs512(RsaVerifyingKey<Sha512>),
    Ps256(PssVerifyingKey<Sha256>),
    Ps384(PssVerifyingKey<Sha384>),
    Ps512(PssVerifyingKey<Sha512>),
}

fn build_uncompressed_sec1(x: &[u8], y: &[u8], coord_len: usize, label: &str) -> Result<Vec<u8>, String> {
    if x.is_empty() || y.is_empty() || x.len() > coord_len || y.len() > coord_len {
        return Err(format!("invalid {label} coordinate length"));
    }
    let mut sec1 = vec![0u8; 1 + coord_len * 2];
    sec1[0] = 0x04;
    sec1[1 + (coord_len - x.len())..1 + coord_len].copy_from_slice(x);
    sec1[1 + coord_len + (coord_len - y.len())..1 + coord_len * 2].copy_from_slice(y);
    Ok(sec1)
}

fn parse_cose_key(cose_bytes: &[u8]) -> Result<CosePublicKey, String> {
    let val: CborValue =
        ciborium::from_reader(cose_bytes).map_err(|_| "invalid COSE public key".to_string())?;
    let CborValue::Map(entries) = val else {
        return Err("COSE key is not a map".to_string());
    };
    let get_int = |key: i128| -> Option<i128> {
        for (k, v) in &entries {
            if let (CborValue::Integer(ki), CborValue::Integer(vi)) = (k, v) {
                if i128::from(*ki) == key {
                    return Some(i128::from(*vi));
                }
            }
        }
        None
    };
    let get_bytes = |key: i128| -> Option<&[u8]> {
        for (k, v) in &entries {
            if let (CborValue::Integer(ki), CborValue::Bytes(b)) = (k, v) {
                if i128::from(*ki) == key {
                    return Some(b.as_slice());
                }
            }
        }
        None
    };

    let alg = get_int(3).ok_or_else(|| "missing COSE alg".to_string())?;
    match alg {
        -7 => {
            // ES256 (P-256)
            let x = get_bytes(-2).ok_or_else(|| "missing P-256 x".to_string())?;
            let y = get_bytes(-3).ok_or_else(|| "missing P-256 y".to_string())?;
            let sec1 = build_uncompressed_sec1(x, y, 32, "P-256")?;
            let vk = P256VerifyingKey::from_sec1_bytes(&sec1)
                .map_err(|_| "invalid P-256 public key".to_string())?;
            Ok(CosePublicKey::Es256(vk))
        }
        -35 => {
            // ES384 (P-384)
            let x = get_bytes(-2).ok_or_else(|| "missing P-384 x".to_string())?;
            let y = get_bytes(-3).ok_or_else(|| "missing P-384 y".to_string())?;
            let sec1 = build_uncompressed_sec1(x, y, 48, "P-384")?;
            let vk = P384VerifyingKey::from_sec1_bytes(&sec1)
                .map_err(|_| "invalid P-384 public key".to_string())?;
            Ok(CosePublicKey::Es384(vk))
        }
        -36 => {
            // ES512 (P-521)
            let x = get_bytes(-2).ok_or_else(|| "missing P-521 x".to_string())?;
            let y = get_bytes(-3).ok_or_else(|| "missing P-521 y".to_string())?;
            let sec1 = build_uncompressed_sec1(x, y, 66, "P-521")?;
            let vk = P521VerifyingKey::from_sec1_bytes(&sec1)
                .map_err(|_| "invalid P-521 public key".to_string())?;
            Ok(CosePublicKey::Es512(vk))
        }
        -8 => {
            // EdDSA (Ed25519)
            let x = get_bytes(-2).ok_or_else(|| "missing Ed25519 key".to_string())?;
            let bytes: [u8; 32] = x
                .try_into()
                .map_err(|_| "invalid Ed25519 key length".to_string())?;
            let vk = EdVerifyingKey::from_bytes(&bytes)
                .map_err(|_| "invalid Ed25519 public key".to_string())?;
            Ok(CosePublicKey::Ed25519(vk))
        }
        -257 | -258 | -259 | -37 | -38 | -39 => {
            let n = get_bytes(-1).ok_or_else(|| "missing RSA n".to_string())?;
            let e = get_bytes(-2).ok_or_else(|| "missing RSA e".to_string())?;
            let pub_key = RsaPublicKey::new(BigUint::from_bytes_be(n), BigUint::from_bytes_be(e))
                .map_err(|_| "invalid RSA public key".to_string())?;
            match alg {
                -257 => Ok(CosePublicKey::Rs256(RsaVerifyingKey::<Sha256>::new(pub_key))),
                -258 => Ok(CosePublicKey::Rs384(RsaVerifyingKey::<Sha384>::new(pub_key))),
                -259 => Ok(CosePublicKey::Rs512(RsaVerifyingKey::<Sha512>::new(pub_key))),
                -37 => Ok(CosePublicKey::Ps256(PssVerifyingKey::<Sha256>::new(pub_key))),
                -38 => Ok(CosePublicKey::Ps384(PssVerifyingKey::<Sha384>::new(pub_key))),
                -39 => Ok(CosePublicKey::Ps512(PssVerifyingKey::<Sha512>::new(pub_key))),
                _ => unreachable!(),
            }
        }
        _ => Err(format!("unsupported COSE algorithm: {alg}")),
    }
}

fn verify_cose_signature(
    key: &CosePublicKey,
    data: &[u8],
    sig_bytes: &[u8],
) -> Result<(), String> {
    match key {
        CosePublicKey::Es256(vk) => {
            let sig = P256DerSignature::from_bytes(sig_bytes)
                .map_err(|_| "invalid ECDSA DER signature".to_string())?;
            vk.verify(data, &sig)
                .map_err(|_| "ECDSA signature verification failed".to_string())
        }
        CosePublicKey::Es384(vk) => {
            let sig = P384DerSignature::from_bytes(sig_bytes)
                .map_err(|_| "invalid ECDSA DER signature".to_string())?;
            vk.verify(data, &sig)
                .map_err(|_| "ECDSA signature verification failed".to_string())
        }
        CosePublicKey::Es512(vk) => {
            let sig = P521Signature::from_der(sig_bytes)
                .map_err(|_| "invalid ECDSA DER signature".to_string())?;
            vk.verify(data, &sig)
                .map_err(|_| "ECDSA signature verification failed".to_string())
        }
        CosePublicKey::Ed25519(vk) => {
            let arr: [u8; 64] = sig_bytes
                .try_into()
                .map_err(|_| "invalid Ed25519 signature length".to_string())?;
            let sig = EdSignature::from_bytes(&arr);
            vk.verify_strict(data, &sig)
                .map_err(|_| "Ed25519 signature verification failed".to_string())
        }
        CosePublicKey::Rs256(vk) => {
            let sig = RsaSignature::try_from(sig_bytes)
                .map_err(|_| "invalid RSA signature".to_string())?;
            vk.verify(data, &sig)
                .map_err(|_| "RSA signature verification failed".to_string())
        }
        CosePublicKey::Rs384(vk) => {
            let sig = RsaSignature::try_from(sig_bytes)
                .map_err(|_| "invalid RSA signature".to_string())?;
            vk.verify(data, &sig)
                .map_err(|_| "RSA signature verification failed".to_string())
        }
        CosePublicKey::Rs512(vk) => {
            let sig = RsaSignature::try_from(sig_bytes)
                .map_err(|_| "invalid RSA signature".to_string())?;
            vk.verify(data, &sig)
                .map_err(|_| "RSA signature verification failed".to_string())
        }
        CosePublicKey::Ps256(vk) => {
            let sig = PssSignature::try_from(sig_bytes)
                .map_err(|_| "invalid RSA-PSS signature".to_string())?;
            vk.verify(data, &sig)
                .map_err(|_| "RSA-PSS signature verification failed".to_string())
        }
        CosePublicKey::Ps384(vk) => {
            let sig = PssSignature::try_from(sig_bytes)
                .map_err(|_| "invalid RSA-PSS signature".to_string())?;
            vk.verify(data, &sig)
                .map_err(|_| "RSA-PSS signature verification failed".to_string())
        }
        CosePublicKey::Ps512(vk) => {
            let sig = PssSignature::try_from(sig_bytes)
                .map_err(|_| "invalid RSA-PSS signature".to_string())?;
            vk.verify(data, &sig)
                .map_err(|_| "RSA-PSS signature verification failed".to_string())
        }
    }
}

fn cbor_map_bytes<'a>(val: &'a CborValue, key: &str) -> Option<&'a [u8]> {
    let CborValue::Map(entries) = val else {
        return None;
    };
    for (k, v) in entries {
        if let (CborValue::Text(kt), CborValue::Bytes(vb)) = (k, v) {
            if kt == key {
                return Some(vb.as_slice());
            }
        }
    }
    None
}

fn decode_b64url(s: &str) -> Result<Vec<u8>, String> {
    let trimmed = s.trim().trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .map_err(|_| "invalid base64url encoding".to_string())
}

fn split_host_port(raw: &str) -> (String, String) {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((h, p)) = rest.split_once("]:") {
            return (h.to_string(), p.to_string());
        }
        return (rest.trim_end_matches(']').to_string(), String::new());
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        if p.chars().all(|c| c.is_ascii_digit()) {
            return (h.to_string(), p.to_string());
        }
    }
    (s.to_string(), String::new())
}

fn row_to_passkey(r: &rusqlite::Row<'_>) -> Result<PasskeyCredential, rusqlite::Error> {
    Ok(PasskeyCredential {
        id: r.get(0)?,
        user_uuid: r.get(1)?,
        rp_id: r.get(2)?,
        credential_id: r.get(3)?,
        name: r.get(4)?,
        credential_data: r.get(5)?,
        aaguid: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
        created_at: parse_db_time(r.get::<_, Option<String>>(7)?),
        last_used_at: parse_db_time_opt(r.get::<_, Option<String>>(8)?),
        creation_user_agent: r.get::<_, Option<String>>(9)?.unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer as _;

    fn encode_ec_cose(alg: i64, crv: i64, x: &[u8], y: &[u8]) -> Vec<u8> {
        let map = CborValue::Map(vec![
            (CborValue::Integer(1.into()), CborValue::Integer(2.into())),
            (CborValue::Integer(3.into()), CborValue::Integer(alg.into())),
            (CborValue::Integer((-1).into()), CborValue::Integer(crv.into())),
            (CborValue::Integer((-2).into()), CborValue::Bytes(x.to_vec())),
            (CborValue::Integer((-3).into()), CborValue::Bytes(y.to_vec())),
        ]);
        let mut out = Vec::new();
        ciborium::into_writer(&map, &mut out).expect("encode COSE");
        out
    }

    #[test]
    fn cose_es384_and_es512_sign_and_verify() {
        let msg = b"lite-plus-passkey-assertion-payload";

        // ES384 (P-384, COSE alg -35, crv 2)
        let sk384 = p384::ecdsa::SigningKey::from_slice(&[0x33u8; 48]).expect("p384 sk");
        let ep384 = sk384.verifying_key().to_encoded_point(false);
        let cose384 = encode_ec_cose(-35, 2, ep384.x().unwrap().as_ref(), ep384.y().unwrap().as_ref());
        let pk384 = parse_cose_key(&cose384).expect("parse ES384 COSE");
        let sig384: P384DerSignature = sk384.sign(msg);
        verify_cose_signature(&pk384, msg, sig384.as_bytes()).expect("verify ES384");
        assert!(verify_cose_signature(&pk384, b"tampered", sig384.as_bytes()).is_err());

        // ES512 (P-521, COSE alg -36, crv 3)
        let mut sk521_bytes = [0x11u8; 66];
        sk521_bytes[0] = 0x00; // ensure scalar < P-521 order
        let sk521 = p521::ecdsa::SigningKey::from_slice(&sk521_bytes).expect("p521 sk");
        let ep521 = P521VerifyingKey::from(&sk521).to_encoded_point(false);
        let cose521 = encode_ec_cose(-36, 3, ep521.x().unwrap().as_ref(), ep521.y().unwrap().as_ref());
        let pk521 = parse_cose_key(&cose521).expect("parse ES512 COSE");
        let sig521: P521Signature = sk521.sign(msg);
        let sig521_der = sig521.to_der();
        verify_cose_signature(&pk521, msg, sig521_der.as_bytes()).expect("verify ES512");
        assert!(verify_cose_signature(&pk521, b"tampered", sig521_der.as_bytes()).is_err());
    }
}
