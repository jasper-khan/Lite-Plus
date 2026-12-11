use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::database::config::{self, ConfigStore};
use crate::database::dbcore::DbCore;
use crate::database::models::OidcProvider;
use crate::utils::{data_masking, random};

const REMOVED_CLOUDFLARE_ACCESS_PROVIDER: &str = "CloudflareAccess";
const STATE_TTL: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigFieldItem {
    pub name: String,
    pub required: bool,
    pub r#type: String,
    pub options: String,
    pub default: String,
    pub help: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GithubAddition {
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QqAddition {
    #[serde(default = "default_qq_url")]
    pub aggregation_url: String,
    #[serde(default)]
    pub app_id: String,
    #[serde(default)]
    pub app_key: String,
    #[serde(default)]
    pub login_type: String,
}

fn default_qq_url() -> String {
    "https://login.qjqq.cn".to_string()
}

impl Default for QqAddition {
    fn default() -> Self {
        Self {
            aggregation_url: default_qq_url(),
            app_id: String::new(),
            app_key: String::new(),
            login_type: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GenericAddition {
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: String,
    #[serde(default)]
    pub auth_url: String,
    #[serde(default)]
    pub token_url: String,
    #[serde(default)]
    pub user_info_url: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub user_id_field: String,
}

#[derive(Debug, Clone)]
pub enum ActiveProvider {
    Github(GithubAddition),
    Qq(QqAddition),
    Generic(GenericAddition),
}

impl ActiveProvider {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Github(_) => "github",
            Self::Qq(_) => "qq",
            Self::Generic(_) => "generic",
        }
    }
}

pub fn provider_exists(name: &str) -> bool {
    matches!(name, "github" | "qq" | "generic")
}

pub fn provider_config_templates() -> HashMap<String, Vec<ConfigFieldItem>> {
    let field = |name: &str, required: bool, default: &str| ConfigFieldItem {
        name: name.to_string(),
        required,
        r#type: "string".to_string(),
        options: String::new(),
        default: default.to_string(),
        help: String::new(),
    };
    let mut map = HashMap::new();
    map.insert(
        "github".to_string(),
        vec![field("client_id", true, ""), field("client_secret", true, "")],
    );
    map.insert(
        "qq".to_string(),
        vec![
            field("aggregation_url", true, "https://login.qjqq.cn"),
            field("app_id", true, ""),
            field("app_key", true, ""),
            field("login_type", true, ""),
        ],
    );
    map.insert(
        "generic".to_string(),
        vec![
            field("client_id", true, ""),
            field("client_secret", true, ""),
            field("auth_url", true, ""),
            field("token_url", true, ""),
            field("user_info_url", true, ""),
            field("scope", false, ""),
            field("user_id_field", true, ""),
        ],
    );
    map
}

pub fn get_oidc_config_by_name(db: &DbCore, name: &str) -> Result<Option<OidcProvider>, String> {
    db.with_conn(|conn| {
        conn.query_row(
            "SELECT name, COALESCE(addition, '{}') FROM oidc_providers WHERE name = ?1",
            params![name],
            |r| {
                Ok(OidcProvider {
                    name: r.get(0)?,
                    addition: r.get(1)?,
                })
            },
        )
        .optional()
    })
}

pub fn save_oidc_config(db: &DbCore, cfg: &OidcProvider) -> Result<(), String> {
    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO oidc_providers (name, addition) VALUES (?1, ?2)
             ON CONFLICT(name) DO UPDATE SET addition = excluded.addition",
            params![cfg.name, cfg.addition],
        )?;
        Ok(())
    })
}

pub fn delete_oidc_config_by_name(db: &DbCore, name: &str) -> Result<(), String> {
    db.with_conn(|conn| {
        conn.execute("DELETE FROM oidc_providers WHERE name = ?1", params![name])?;
        Ok(())
    })
}

pub struct OAuthManager {
    active: Mutex<ActiveProvider>,
    states: Mutex<HashMap<String, Instant>>,
    http: reqwest::Client,
}

impl OAuthManager {
    pub fn new() -> Self {
        Self {
            active: Mutex::new(ActiveProvider::Github(GithubAddition::default())),
            states: Mutex::new(HashMap::new()),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .build()
                .expect("oauth http client"),
        }
    }

    pub fn current_name(&self) -> &'static str {
        self.active.lock().unwrap().name()
    }

    pub fn initialize(&self, db: &DbCore, cfg: &ConfigStore) -> Result<(), String> {
        let _ = delete_oidc_config_by_name(db, REMOVED_CLOUDFLARE_ACCESS_PROVIDER);
        if cfg.get_string_no_write(config::OAUTH_PROVIDER_KEY, "github")
            == REMOVED_CLOUDFLARE_ACCESS_PROVIDER
        {
            let _ = cfg.set(config::OAUTH_PROVIDER_KEY, &"github");
        }

        let defaults = [
            ("github", serde_json::to_string(&GithubAddition::default()).unwrap()),
            ("qq", serde_json::to_string(&QqAddition::default()).unwrap()),
            ("generic", serde_json::to_string(&GenericAddition::default()).unwrap()),
        ];
        for (name, addition) in defaults {
            if get_oidc_config_by_name(db, name)?.is_none() {
                save_oidc_config(
                    db,
                    &OidcProvider {
                        name: name.to_string(),
                        addition,
                    },
                )?;
            }
        }

        let chosen = cfg.get_string_no_write(config::OAUTH_PROVIDER_KEY, "github");
        if chosen.is_empty() || chosen == "none" {
            return self.load_provider("github", "{}");
        }
        match get_oidc_config_by_name(db, &chosen)? {
            Some(row) => self.load_provider(&row.name, &row.addition),
            None => self.load_provider("github", "{}"),
        }
    }

    pub fn load_provider(&self, name: &str, config_json: &str) -> Result<(), String> {
        let json_str = if config_json.trim().is_empty() {
            "{}"
        } else {
            config_json
        };
        let provider = match name {
            "github" => ActiveProvider::Github(
                serde_json::from_str(json_str)
                    .map_err(|e| format!("failed to unmarshal config for provider github: {e}"))?,
            ),
            "qq" => ActiveProvider::Qq(
                serde_json::from_str(json_str)
                    .map_err(|e| format!("failed to unmarshal config for provider qq: {e}"))?,
            ),
            "generic" => ActiveProvider::Generic(
                serde_json::from_str(json_str)
                    .map_err(|e| format!("failed to unmarshal config for provider generic: {e}"))?,
            ),
            other => return Err(format!("provider {other} not found")),
        };
        *self.active.lock().unwrap() = provider;
        self.states.lock().unwrap().clear();
        Ok(())
    }

    fn remember_state(&self, state: &str) {
        let now = Instant::now();
        let mut guard = self.states.lock().unwrap();
        guard.retain(|_, exp| *exp > now);
        guard.insert(state.to_string(), now + STATE_TTL);
    }

    fn verify_and_consume_state(&self, state: &str) -> bool {
        if state.is_empty() {
            return false;
        }
        let now = Instant::now();
        let mut guard = self.states.lock().unwrap();
        match guard.remove(state) {
            Some(exp) => exp > now,
            None => false,
        }
    }

    pub async fn get_authorization_url(&self, redirect_uri: &str) -> (String, String) {
        let state = random::generate_random_string(16);
        let provider = self.active.lock().unwrap().clone();
        match provider {
            ActiveProvider::Github(cfg) => {
                let url = format!(
                    "https://github.com/login/oauth/authorize?client_id={}&state={}&scope=user:email",
                    encode_q(&cfg.client_id),
                    encode_q(&state)
                );
                self.remember_state(&state);
                (url, state)
            }
            ActiveProvider::Generic(cfg) => {
                let url = format!(
                    "{}?client_id={}&state={}&scope={}&redirect_uri={}&response_type=code",
                    cfg.auth_url,
                    encode_q(&cfg.client_id),
                    encode_q(&state),
                    encode_q(&cfg.scope),
                    encode_q(redirect_uri),
                );
                self.remember_state(&state);
                (url, state)
            }
            ActiveProvider::Qq(cfg) => {
                let req_url = format!(
                    "{}/connect.php?act=login&appid={}&appkey={}&type={}&redirect_uri={}",
                    cfg.aggregation_url,
                    encode_q(&cfg.app_id),
                    encode_q(&cfg.app_key),
                    encode_q(&cfg.login_type),
                    encode_q(redirect_uri),
                );
                let Ok(resp) = self.http.get(&req_url).send().await else {
                    return (String::new(), state);
                };
                let Ok(body) = resp.json::<Value>().await else {
                    return (String::new(), state);
                };
                if body.get("code").and_then(Value::as_i64) != Some(0) {
                    return (String::new(), state);
                }
                let url = body
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                self.remember_state(&state);
                (url, state)
            }
        }
    }

    pub async fn on_callback(
        &self,
        state: &str,
        query: &HashMap<String, String>,
        callback_uri: &str,
    ) -> Result<(String, String), String> {
        if !self.verify_and_consume_state(state) {
            return Err("invalid state".to_string());
        }
        let code = query.get("code").cloned().unwrap_or_default();
        if code.is_empty() {
            return Err("no code provided".to_string());
        }
        let provider = self.active.lock().unwrap().clone();
        match provider {
            ActiveProvider::Github(cfg) => {
                let resp = self
                    .http
                    .post("https://github.com/login/oauth/access_token")
                    .query(&[
                        ("client_id", cfg.client_id.as_str()),
                        ("client_secret", cfg.client_secret.as_str()),
                        ("code", code.as_str()),
                    ])
                    .header("Accept", "application/json")
                    .send()
                    .await
                    .map_err(|e| {
                        format!(
                            "failed to get access token: {}",
                            data_masking(&e.to_string(), &[&cfg.client_secret, &cfg.client_id])
                        )
                    })?;
                if !resp.status().is_success() {
                    return Err(format!(
                        "github token exchange failed with status {}",
                        resp.status().as_u16()
                    ));
                }
                let tok: Value = resp.json().await.map_err(|e| {
                    format!(
                        "failed to parse access token response: {}",
                        data_masking(&e.to_string(), &[&cfg.client_secret, &cfg.client_id])
                    )
                })?;
                let access_token = extract_oauth_access_token(&tok, "github")?;
                let uresp = self
                    .http
                    .get("https://api.github.com/user")
                    .header("Authorization", format!("Bearer {access_token}"))
                    .header("Accept", "application/json")
                    .header("User-Agent", "Lite-Plus")
                    .send()
                    .await
                    .map_err(|e| format!("failed to get user info: {e}"))?;
                if !uresp.status().is_success() {
                    return Err(format!(
                        "github user info request failed with status {}",
                        uresp.status().as_u16()
                    ));
                }
                let user: Value = uresp
                    .json()
                    .await
                    .map_err(|e| format!("failed to parse user info response: {e}"))?;
                let id = extract_github_user_id(&user)?;
                Ok(("github".to_string(), id))
            }
            ActiveProvider::Generic(cfg) => {
                let form = [
                    ("client_id", cfg.client_id.as_str()),
                    ("client_secret", cfg.client_secret.as_str()),
                    ("code", code.as_str()),
                    ("redirect_uri", callback_uri),
                    ("grant_type", "authorization_code"),
                ];
                let resp = self
                    .http
                    .post(&cfg.token_url)
                    .header("Accept", "application/json")
                    .form(&form)
                    .send()
                    .await
                    .map_err(|e| {
                        format!(
                            "failed to get access token: {}",
                            data_masking(&e.to_string(), &[&cfg.client_secret, &cfg.client_id])
                        )
                    })?;
                if !resp.status().is_success() {
                    return Err(format!(
                        "oauth token exchange failed with status {}",
                        resp.status().as_u16()
                    ));
                }
                let tok: Value = resp.json().await.map_err(|e| {
                    format!(
                        "failed to parse access token response: {}",
                        data_masking(&e.to_string(), &[&cfg.client_secret, &cfg.client_id])
                    )
                })?;
                let access_token = extract_oauth_access_token(&tok, "generic")?;
                let uresp = self
                    .http
                    .get(&cfg.user_info_url)
                    .header("Authorization", format!("Bearer {access_token}"))
                    .header("Accept", "application/json")
                    .send()
                    .await
                    .map_err(|e| format!("failed to get user info: {e}"))?;
                if !uresp.status().is_success() {
                    return Err(format!(
                        "oauth user info request failed with status {}",
                        uresp.status().as_u16()
                    ));
                }
                let user: Value = uresp
                    .json()
                    .await
                    .map_err(|e| format!("failed to parse user info response: {e}"))?;
                let uid = extract_generic_user_id(&user, &cfg.user_id_field)?;
                Ok(("generic".to_string(), uid))
            }
            ActiveProvider::Qq(cfg) => {
                let login_type = query
                    .get("type")
                    .filter(|s| !s.is_empty())
                    .cloned()
                    .unwrap_or(cfg.login_type.clone());
                let cb_url = format!(
                    "{}/connect.php?act=callback&appid={}&appkey={}&type={}&code={}",
                    cfg.aggregation_url,
                    encode_q(&cfg.app_id),
                    encode_q(&cfg.app_key),
                    encode_q(&login_type),
                    encode_q(&code),
                );
                let resp = self
                    .http
                    .get(&cb_url)
                    .send()
                    .await
                    .map_err(|e| format!("failed to get user info: {e}"))?;
                if !resp.status().is_success() {
                    return Err(format!(
                        "HTTP request failed with status code: {}",
                        resp.status().as_u16()
                    ));
                }
                let body: Value = resp
                    .json()
                    .await
                    .map_err(|e| format!("failed to parse callback response: {e}"))?;
                let code_num = body.get("code").and_then(Value::as_i64).unwrap_or(-1);
                if code_num != 0 {
                    let msg = body.get("msg").and_then(Value::as_str).unwrap_or("");
                    return Err(format!("QQ login callback failed with code {code_num}: {msg}"));
                }
                let social_uid = body
                    .get("social_uid")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if social_uid.is_empty() {
                    return Err("empty social_uid returned".to_string());
                }
                Ok(("qq".to_string(), social_uid))
            }
        }
    }
}

pub fn extract_oauth_access_token(tok: &Value, provider: &str) -> Result<String, String> {
    if let Some(err) = tok
        .get("error")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let desc = tok
            .get("error_description")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if desc.is_empty() {
            return Err(format!("{provider} oauth token error: {err}"));
        }
        return Err(format!("{provider} oauth token error: {err} ({desc})"));
    }
    let token = tok
        .get("access_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if token.is_empty() {
        return Err(format!("{provider} oauth response missing access_token"));
    }
    Ok(token.to_string())
}

pub fn extract_github_user_id(user: &Value) -> Result<String, String> {
    let id = user
        .get("id")
        .and_then(Value::as_i64)
        .filter(|&n| n > 0)
        .ok_or_else(|| "invalid or missing positive github user id".to_string())?;
    Ok(id.to_string())
}

pub fn extract_generic_user_id(user: &Value, field: &str) -> Result<String, String> {
    let uid_val = user
        .get(field)
        .ok_or_else(|| format!("user id field '{field}' not found in user info response"))?;
    let uid = match uid_val {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    };
    if uid.is_empty() {
        return Err(format!("user id field '{field}' is empty or invalid"));
    }
    Ok(uid)
}

fn encode_q(s: &str) -> String {
    utf8_percent_encode(s, NON_ALPHANUMERIC).to_string()
}
