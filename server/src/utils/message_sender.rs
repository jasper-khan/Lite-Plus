use std::collections::{BTreeMap, HashMap, HashSet};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use lettre::address::Envelope;
use lettre::transport::smtp::authentication::{Credentials, Mechanism};
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::{Address, AsyncSmtpTransport, AsyncTransport, Tokio1Executor};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::database::auditlog;
use crate::database::config::{self, ConfigStore};
use crate::database::dbcore::DbCore;
use crate::database::models::Client;
use crate::utils::helper_ipc::HelperClient;
use crate::utils::log;

pub const DEFAULT_NOTIFICATION_TEMPLATE: &str =
    "{{emoji}}{{emoji}}{{emoji}}\nEvent: {{event}}\nClients: {{client}}\nMessage: {{message}}\nTime: {{time}}";

pub const DEFAULT_DIGEST_SECONDS: i64 = 5;
pub const MIN_DIGEST_SECONDS: i64 = 1;
pub const MAX_DIGEST_SECONDS: i64 = 3600;

pub const KIND_OFFLINE: &str = "offline";
pub const KIND_ONLINE: &str = "online";
pub const KIND_LOAD: &str = "load";
pub const KIND_TRAFFIC: &str = "traffic";
pub const KIND_EXPIRE: &str = "expire";
pub const KIND_RENEW: &str = "renew";
pub const KIND_LOGIN: &str = "login";
pub const KIND_PING_LOSS: &str = "ping_loss";
pub const KIND_PING_LATENCY: &str = "ping_latency";
pub const KIND_TRAFFIC_REPORT_DAILY: &str = "traffic_report_daily";
pub const KIND_TRAFFIC_REPORT_WEEKLY: &str = "traffic_report_weekly";
pub const KIND_TRAFFIC_REPORT_MONTHLY: &str = "traffic_report_monthly";
pub const KIND_RETURN_ROUTE: &str = "return_route";
pub const KIND_MAINLAND_REACHABILITY: &str = "mainland_reachability";

pub const ALL_KINDS: &[&str] = &[
    KIND_OFFLINE,
    KIND_ONLINE,
    KIND_LOAD,
    KIND_TRAFFIC,
    KIND_EXPIRE,
    KIND_RENEW,
    KIND_LOGIN,
    KIND_PING_LOSS,
    KIND_PING_LATENCY,
    KIND_TRAFFIC_REPORT_DAILY,
    KIND_TRAFFIC_REPORT_WEEKLY,
    KIND_TRAFFIC_REPORT_MONTHLY,
    KIND_RETURN_ROUTE,
    KIND_MAINLAND_REACHABILITY,
];

pub const EVENT_OFFLINE: &str = "Offline";
pub const EVENT_ONLINE: &str = "Online";
pub const EVENT_EXPIRE: &str = "Expire";
pub const EVENT_RENEW: &str = "Renew";
pub const EVENT_LOGIN: &str = "Login";
pub const EVENT_ALERT: &str = "Alert";
pub const EVENT_TRAFFIC: &str = "Traffic";
pub const EVENT_D_REPORT: &str = "DReport";
pub const EVENT_W_REPORT: &str = "WReport";
pub const EVENT_M_REPORT: &str = "MReport";
pub const EVENT_PING_LOSS: &str = "延迟监测告警";
pub const EVENT_RETURN_ROUTE: &str = "回程线路告警";

pub const PROVIDER_EMPTY: &str = "empty";
pub const PROVIDER_EMAIL: &str = "email";
pub const PROVIDER_TELEGRAM: &str = "telegram";
pub const PROVIDER_BARK: &str = "bark";
pub const PROVIDER_SERVERCHAN3: &str = "Server酱³";
pub const PROVIDER_SERVERCHANTURBO: &str = "Server酱Turbo";
pub const PROVIDER_WEBHOOK: &str = "webhook";
pub const PROVIDER_JAVASCRIPT: &str = "Javascript";

pub const ALL_PROVIDERS: &[&str] = &[
    PROVIDER_EMPTY,
    PROVIDER_EMAIL,
    PROVIDER_TELEGRAM,
    PROVIDER_BARK,
    PROVIDER_SERVERCHAN3,
    PROVIDER_SERVERCHANTURBO,
    PROVIDER_WEBHOOK,
    PROVIDER_JAVASCRIPT,
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageSenderProviderRow {
    pub name: String,
    pub addition: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventMessage {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    pub event: String,
    #[serde(default)]
    pub clients: Vec<Client>,
    pub time: DateTime<Utc>,
    pub message: String,
    #[serde(default)]
    pub emoji: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigItemMeta {
    pub name: String,
    pub required: bool,
    #[serde(rename = "type")]
    pub field_type: String,
    pub options: String,
    pub default: String,
    pub help: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EmailConfig {
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_smtp_port")]
    pub port: i32,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub sender: String,
    #[serde(default)]
    pub receiver: String,
    #[serde(default)]
    pub use_ssl: bool,
    #[serde(default)]
    pub use_login_auth: bool,
}

fn default_smtp_port() -> i32 {
    587
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TelegramConfig {
    #[serde(default)]
    pub bot_token: String,
    #[serde(default)]
    pub chat_id: String,
    #[serde(default)]
    pub message_thread_id: String,
    #[serde(default)]
    pub endpoint: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BarkConfig {
    #[serde(default)]
    pub server_url: String,
    #[serde(default)]
    pub device_key: String,
    #[serde(default)]
    pub icon: String,
    #[serde(default)]
    pub level: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerChan3Config {
    #[serde(default)]
    pub api_url: String,
    #[serde(default)]
    pub tags: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerChanTurboConfig {
    #[serde(default)]
    pub api_url: String,
    #[serde(default)]
    pub channel: String,
    #[serde(default)]
    pub noip: String,
    #[serde(default)]
    pub openid: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WebhookConfig {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub content_type: String,
    #[serde(default)]
    pub headers: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JavaScriptConfig {
    #[serde(default)]
    pub script: String,
}

#[derive(Debug, Clone)]
enum LoadedProvider {
    Empty,
    Email(EmailConfig),
    Telegram(TelegramConfig),
    Bark(BarkConfig),
    ServerChan3(ServerChan3Config),
    ServerChanTurbo(ServerChanTurboConfig),
    Webhook(WebhookConfig),
    JavaScript(JavaScriptConfig),
}

struct DigestBatch {
    event: EventMessage,
    seen: HashSet<String>,
    timer: Option<tokio::task::JoinHandle<()>>,
}

pub struct MessageSenderService {
    db: Arc<DbCore>,
    config: Arc<ConfigStore>,
    helper: Arc<HelperClient>,
    http: reqwest::Client,
    providers: Mutex<HashMap<String, LoadedProvider>>,
    digests: Mutex<HashMap<String, DigestBatch>>,
}

impl MessageSenderService {
    pub fn new(db: Arc<DbCore>, config: Arc<ConfigStore>, helper: Arc<HelperClient>) -> Arc<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Arc::new(Self {
            db,
            config,
            helper,
            http,
            providers: Mutex::new(HashMap::new()),
            digests: Mutex::new(HashMap::new()),
        })
    }

    pub fn provider_exists(name: &str) -> bool {
        ALL_PROVIDERS.contains(&name)
    }

    pub fn get_sender_configs() -> BTreeMap<String, Vec<ConfigItemMeta>> {
        let mut map = BTreeMap::new();
        map.insert(PROVIDER_EMPTY.to_string(), vec![]);
        map.insert(
            PROVIDER_EMAIL.to_string(),
            vec![
                item("host", true, "string", "", "", ""),
                item("port", true, "int", "", "587", ""),
                item("username", false, "string", "", "", ""),
                item("password", false, "string", "", "", ""),
                item("sender", false, "string", "", "", ""),
                item("receiver", false, "string", "", "", ""),
                item("use_ssl", false, "bool", "", "false", ""),
                item(
                    "use_login_auth",
                    false,
                    "bool",
                    "",
                    "false",
                    "Use LOGIN authentication method instead of PLAIN. Enable this if you encounter authentication errors with Microsoft (Outlook/Office365), NetEase (163.com), or other email providers",
                ),
            ],
        );
        map.insert(
            PROVIDER_TELEGRAM.to_string(),
            vec![
                item("bot_token", true, "string", "", "", ""),
                item("chat_id", true, "string", "", "", ""),
                item(
                    "message_thread_id",
                    false,
                    "string",
                    "",
                    "",
                    "Optional. Unique identifier of a message thread to which the message belongs; for supergroups only",
                ),
                item(
                    "endpoint",
                    true,
                    "string",
                    "",
                    "https://api.telegram.org/bot",
                    "Telegram API endpoint, default is https://api.telegram.org/bot",
                ),
            ],
        );
        map.insert(
            PROVIDER_BARK.to_string(),
            vec![
                item(
                    "server_url",
                    true,
                    "string",
                    "",
                    "https://api.day.app",
                    "Bark server URL, e.g., https://api.day.app or your self-hosted server address",
                ),
                item(
                    "device_key",
                    true,
                    "string",
                    "",
                    "",
                    "Your Bark device key, which can be found in the Bark App",
                ),
                item(
                    "icon",
                    false,
                    "string",
                    "",
                    "",
                    "Push notification icon, supports URL or system icon name",
                ),
                item(
                    "level",
                    false,
                    "option",
                    "active,timeSensitive,passive,critical",
                    "timeSensitive",
                    "Push notification level: active, timeSensitive (default), passive, critical",
                ),
            ],
        );
        map.insert(
            PROVIDER_SERVERCHAN3.to_string(),
            vec![
                item(
                    "api_url",
                    true,
                    "string",
                    "",
                    "",
                    "接口完整地址，例如 https://<uid>.push.ft07.com/send/<sendkey>.send；参考：https://sc3.ft07.com/",
                ),
                item(
                    "tags",
                    false,
                    "string",
                    "",
                    "",
                    "可选标签，使用 | 分割，例如 tag1|tag2|tag3",
                ),
            ],
        );
        map.insert(
            PROVIDER_SERVERCHANTURBO.to_string(),
            vec![
                item(
                    "api_url",
                    true,
                    "string",
                    "",
                    "",
                    "接口完整地址，例如 https://sctapi.ftqq.com/<sendkey>.send；参考：https://sct.ftqq.com/",
                ),
                item(
                    "channel",
                    false,
                    "string",
                    "",
                    "",
                    "消息通道，可选，多个用 | 隔开，例如 9|66",
                ),
                item(
                    "noip",
                    false,
                    "string",
                    "",
                    "",
                    "是否隐藏调用IP，填 1 隐藏；为空则不隐藏",
                ),
                item(
                    "openid",
                    false,
                    "string",
                    "",
                    "",
                    "抄送 openid，测试号用 , 分隔；企业微信应用用 | 分隔",
                ),
            ],
        );
        map.insert(
            PROVIDER_WEBHOOK.to_string(),
            vec![
                item("url", true, "string", "", "", ""),
                item("method", false, "option", "POST,GET", "GET", ""),
                item("content_type", false, "string", "", "application/json", ""),
                item("headers", false, "string", "", "", "HTTP headers in JSON format"),
                item(
                    "body",
                    false,
                    "string",
                    "",
                    "{\"message\":\"{{message}}\",\"title\":\"{{title}}\"}",
                    "",
                ),
                item("username", false, "string", "", "", ""),
                item("password", false, "string", "", "", ""),
            ],
        );
        map.insert(
            PROVIDER_JAVASCRIPT.to_string(),
            vec![item(
                "script",
                true,
                "richtext",
                "",
                "",
                "JavaScript code (ES6 supported) that implements sendMessage(message, title) and optionally sendEvent(event) functions. Both should return a Promise or boolean. Available APIs: fetch(), xhr(), console.log().",
            )],
        );
        map
    }

    pub async fn initialize(&self) {
        self.seed_default_providers();
        if let Err(e) = self.ensure_routes() {
            log::error(
                "message-sender",
                &format!("Failed to prepare notification routes: {e}"),
            );
        }
        if let Err(e) = self.sync_providers().await {
            log::error(
                "message-sender",
                &format!("Failed to load notification channels: {e}"),
            );
        }
    }

    pub async fn shutdown(self: &Arc<Self>) {
        self.flush_digest_batches().await;
        self.providers.lock().unwrap().clear();
        self.helper.shutdown().await;
    }

    fn seed_default_providers(&self) {
        for &name in ALL_PROVIDERS {
            if self.get_provider_config_by_name(name).ok().flatten().is_some() {
                continue;
            }
            let default_json = match name {
                PROVIDER_EMPTY => "{}".to_string(),
                PROVIDER_EMAIL => {
                    serde_json::to_string(&EmailConfig::default()).unwrap_or_else(|_| "{}".into())
                }
                PROVIDER_TELEGRAM => serde_json::to_string(&TelegramConfig::default())
                    .unwrap_or_else(|_| "{}".into()),
                PROVIDER_BARK => {
                    serde_json::to_string(&BarkConfig::default()).unwrap_or_else(|_| "{}".into())
                }
                PROVIDER_SERVERCHAN3 => serde_json::to_string(&ServerChan3Config::default())
                    .unwrap_or_else(|_| "{}".into()),
                PROVIDER_SERVERCHANTURBO => {
                    serde_json::to_string(&ServerChanTurboConfig::default())
                        .unwrap_or_else(|_| "{}".into())
                }
                PROVIDER_WEBHOOK => {
                    serde_json::to_string(&WebhookConfig::default()).unwrap_or_else(|_| "{}".into())
                }
                PROVIDER_JAVASCRIPT => serde_json::to_string(&JavaScriptConfig::default())
                    .unwrap_or_else(|_| "{}".into()),
                _ => "{}".to_string(),
            };
            let _ = self.save_provider_config(&MessageSenderProviderRow {
                name: name.to_string(),
                addition: default_json,
            });
        }
    }

    pub fn get_provider_config_by_name(
        &self,
        name: &str,
    ) -> Result<Option<MessageSenderProviderRow>, String> {
        self.db.with_conn(|conn| {
            let row = conn
                .query_row(
                    "SELECT name, addition FROM message_sender_providers WHERE name = ?1",
                    params![name],
                    |r| {
                        Ok(MessageSenderProviderRow {
                            name: r.get(0)?,
                            addition: r.get::<_, Option<String>>(1)?.unwrap_or_else(|| "{}".into()),
                        })
                    },
                )
                .optional()?;
            Ok(row)
        })
    }

    pub fn save_provider_config(&self, cfg: &MessageSenderProviderRow) -> Result<(), String> {
        let addition = if cfg.addition.trim().is_empty() {
            "{}".to_string()
        } else {
            cfg.addition.clone()
        };
        self.db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO message_sender_providers (name, addition) VALUES (?1, ?2)
                 ON CONFLICT(name) DO UPDATE SET addition = excluded.addition",
                params![cfg.name, addition],
            )?;
            Ok(())
        })
    }

    pub fn seed_routes(method: &str) -> BTreeMap<String, Vec<String>> {
        let method = method.trim();
        let channels = if !method.is_empty() && method != "none" && method != PROVIDER_EMPTY {
            vec![method.to_string()]
        } else {
            Vec::new()
        };
        let mut out = BTreeMap::new();
        for &k in ALL_KINDS {
            out.insert(k.to_string(), channels.clone());
        }
        out
    }

    pub fn ensure_routes(&self) -> Result<(), String> {
        let existing_val = self.config.get_value(config::NOTIFICATION_ROUTES_KEY)?;
        let existing: Option<HashMap<String, Vec<String>>> = match existing_val {
            Some(v) => Some(serde_json::from_value(v).map_err(|e| format!("decode notification routes: {e}"))?),
            None => None,
        };
        let missing = existing.is_none();
        let migrated_val = self
            .config
            .get_value(config::NOTIFICATION_ROUTES_MIGRATED_KEY)?;
        let migrated = match migrated_val {
            Some(v) => v
                .as_bool()
                .ok_or_else(|| "invalid notification_routes_migrated value".to_string())?,
            None => false,
        };
        let has_channel = existing
            .as_ref()
            .map(|r| ALL_KINDS.iter().any(|k| r.get(*k).map(|v| !v.is_empty()).unwrap_or(false)))
            .unwrap_or(false);
        if !missing && (migrated || has_channel) {
            if !migrated {
                self.config
                    .set(config::NOTIFICATION_ROUTES_MIGRATED_KEY, &true)?;
            }
            return Ok(());
        }
        let method = self
            .config
            .get_string_no_write(config::NOTIFICATION_METHOD_KEY, "none");
        let seed_name = self.method_to_seed(&method)?;
        let routes = Self::seed_routes(&seed_name);
        self.config.set(config::NOTIFICATION_ROUTES_KEY, &routes)?;
        self.config
            .set(config::NOTIFICATION_ROUTES_MIGRATED_KEY, &true)?;
        Ok(())
    }

    fn method_to_seed(&self, method: &str) -> Result<String, String> {
        let m = method.trim();
        if m.is_empty() || m == "none" || m == PROVIDER_EMPTY || !Self::provider_exists(m) {
            return Ok(String::new());
        }
        if self.get_provider_config_by_name(m)?.is_some() {
            Ok(m.to_string())
        } else {
            Ok(String::new())
        }
    }

    pub fn channel_selected(&self, name: &str) -> Result<bool, String> {
        let name = name.trim();
        if name.is_empty() {
            return Ok(false);
        }
        let Some(raw) = self
            .config
            .get_value(config::NOTIFICATION_ROUTES_KEY)
            .ok()
            .flatten()
        else {
            return Ok(false);
        };
        let routes: HashMap<String, Vec<String>> =
            serde_json::from_value(raw).map_err(|e| e.to_string())?;
        Ok(routes.values().any(|ch| ch.iter().any(|c| c == name)))
    }

    pub fn normalize_routes(raw: &Value) -> Result<BTreeMap<String, Vec<String>>, String> {
        let Some(obj) = raw.as_object() else {
            return Err("notification routes must be an object".to_string());
        };
        let known: HashSet<&str> = ALL_KINDS.iter().copied().collect();
        for k in obj.keys() {
            if !known.contains(k.as_str()) {
                return Err(format!("unknown notification kind {k}"));
            }
        }
        let mut out = BTreeMap::new();
        for &kind in ALL_KINDS {
            let channels = match obj.get(kind) {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(arr)) => {
                    let mut seen = HashSet::new();
                    let mut list = Vec::new();
                    for item in arr {
                        let Some(name_raw) = item.as_str() else {
                            return Err(format!("{kind}: channel name must be a string"));
                        };
                        let name = name_raw.trim();
                        if name.is_empty() || name == "none" || name == PROVIDER_EMPTY {
                            return Err(format!("{kind}: channel {name:?} cannot be selected"));
                        }
                        if !Self::provider_exists(name) {
                            return Err(format!("{kind}: unknown channel {name}"));
                        }
                        if seen.insert(name.to_string()) {
                            list.push(name.to_string());
                        }
                    }
                    list
                }
                _ => return Err(format!("{kind}: channels must be a list")),
            };
            out.insert(kind.to_string(), channels);
        }
        Ok(out)
    }

    pub fn normalize_digest_seconds(raw: &Value) -> Result<i64, String> {
        let err = "digest window must be a whole number of seconds from 1 to 3600";
        let Some(f) = raw.as_f64() else {
            return Err(err.to_string());
        };
        if !f.is_finite() || f.trunc() != f {
            return Err(err.to_string());
        }
        let secs = f as i64;
        if !(MIN_DIGEST_SECONDS..=MAX_DIGEST_SECONDS).contains(&secs) {
            return Err(err.to_string());
        }
        Ok(secs)
    }

    pub async fn sync_providers(&self) -> Result<(), String> {
        let Some(raw) = self
            .config
            .get_value(config::NOTIFICATION_ROUTES_KEY)
            .ok()
            .flatten()
        else {
            return Ok(());
        };
        let routes: HashMap<String, Vec<String>> =
            serde_json::from_value(raw).map_err(|e| e.to_string())?;
        let mut needed = HashSet::new();
        for channels in routes.values() {
            for ch in channels {
                if !ch.trim().is_empty() {
                    needed.insert(ch.trim().to_string());
                }
            }
        }
        {
            let mut g = self.providers.lock().unwrap();
            g.retain(|k, _| needed.contains(k));
        }
        let mut errs = Vec::new();
        for name in needed {
            match self.get_provider_config_by_name(&name) {
                Ok(Some(cfg)) => {
                    if let Err(e) = self.load_provider(&name, &cfg.addition).await {
                        errs.push(e);
                    }
                }
                Ok(None) => errs.push(format!("{name}: provider config not found")),
                Err(e) => errs.push(format!("{name}: {e}")),
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }

    pub async fn load_provider(&self, name: &str, addition: &str) -> Result<(), String> {
        if !Self::provider_exists(name) {
            return Err(format!("message sender provider not found: {name}"));
        }
        let parsed = self.parse_and_init_provider(name, addition).await?;
        self.providers
            .lock()
            .unwrap()
            .insert(name.to_string(), parsed);
        Ok(())
    }

    pub fn unload_provider(&self, name: &str) {
        self.providers.lock().unwrap().remove(name);
    }

    async fn parse_and_init_provider(
        &self,
        name: &str,
        addition: &str,
    ) -> Result<LoadedProvider, String> {
        let json_str = if addition.trim().is_empty() {
            "{}"
        } else {
            addition
        };
        match name {
            PROVIDER_EMPTY => Ok(LoadedProvider::Empty),
            PROVIDER_EMAIL => {
                let cfg: EmailConfig = serde_json::from_str(json_str)
                    .map_err(|e| format!("failed to load config for provider {name}: {e}"))?;
                Ok(LoadedProvider::Email(cfg))
            }
            PROVIDER_TELEGRAM => {
                let cfg: TelegramConfig = serde_json::from_str(json_str)
                    .map_err(|e| format!("failed to load config for provider {name}: {e}"))?;
                Ok(LoadedProvider::Telegram(cfg))
            }
            PROVIDER_BARK => {
                let cfg: BarkConfig = serde_json::from_str(json_str)
                    .map_err(|e| format!("failed to load config for provider {name}: {e}"))?;
                if !cfg.server_url.trim().is_empty() {
                    url::Url::parse(cfg.server_url.trim())
                        .map_err(|e| format!("invalid server URL: {e}"))?;
                }
                Ok(LoadedProvider::Bark(cfg))
            }
            PROVIDER_SERVERCHAN3 => {
                let cfg: ServerChan3Config = serde_json::from_str(json_str)
                    .map_err(|e| format!("failed to load config for provider {name}: {e}"))?;
                Ok(LoadedProvider::ServerChan3(cfg))
            }
            PROVIDER_SERVERCHANTURBO => {
                let cfg: ServerChanTurboConfig = serde_json::from_str(json_str)
                    .map_err(|e| format!("failed to load config for provider {name}: {e}"))?;
                Ok(LoadedProvider::ServerChanTurbo(cfg))
            }
            PROVIDER_WEBHOOK => {
                let cfg: WebhookConfig = serde_json::from_str(json_str)
                    .map_err(|e| format!("failed to load config for provider {name}: {e}"))?;
                Ok(LoadedProvider::Webhook(cfg))
            }
            PROVIDER_JAVASCRIPT => {
                let cfg: JavaScriptConfig = serde_json::from_str(json_str)
                    .map_err(|e| format!("failed to load config for provider {name}: {e}"))?;
                if cfg.script.trim().is_empty() {
                    return Err("failed to init provider Javascript: JavaScript script is empty".to_string());
                }
                self.helper
                    .call("js_sender.validate", json!({ "script": cfg.script }))
                    .await
                    .map_err(|e| format!("failed to init provider Javascript: {e}"))?;
                Ok(LoadedProvider::JavaScript(cfg))
            }
            _ => Err(format!("message sender provider not found: {name}")),
        }
    }

    pub async fn send_event(self: &Arc<Self>, mut event: EventMessage) -> Result<(), String> {
        if event.time.timestamp() == 0 {
            event.time = Utc::now();
        }
        let enabled = self
            .config
            .get_bool_no_write(config::NOTIFICATION_ENABLED_KEY, false);
        if !enabled {
            return Ok(());
        }
        if event.kind.trim().is_empty() {
            return Err("notification kind is required".to_string());
        }
        let channels = self.stored_channels(&event.kind)?;
        if channels.is_empty() {
            return Ok(());
        }
        let digest_enabled = self
            .config
            .get_bool_no_write(config::NOTIFICATION_DIGEST_ENABLED_KEY, false);
        if digest_enabled && is_digestible_kind(&event.kind) {
            let mut secs = self
                .config
                .get_i64_no_write(config::NOTIFICATION_DIGEST_SECONDS_KEY, DEFAULT_DIGEST_SECONDS);
            if !(MIN_DIGEST_SECONDS..=MAX_DIGEST_SECONDS).contains(&secs) {
                secs = DEFAULT_DIGEST_SECONDS;
            }
            self.enqueue_digest(event, Duration::from_secs(secs as u64));
            return Ok(());
        }
        let template = self.notification_template();
        self.deliver_prepared(&event, &channels, &template).await
    }

    pub async fn send_test_event_to(
        &self,
        name: &str,
        mut event: EventMessage,
    ) -> Result<(), String> {
        let name = name.trim();
        if name.is_empty() || name == "none" || name == PROVIDER_EMPTY {
            return Err("provider is required".to_string());
        }
        if !Self::provider_exists(name) {
            return Err(format!("message sender provider not found: {name}"));
        }
        if event.time.timestamp() == 0 {
            event.time = Utc::now();
        }
        let template = self.notification_template();
        match self.deliver_to(name, &event, &template).await {
            Ok(()) => {
                auditlog::event(
                    &self.db,
                    "",
                    "",
                    "info",
                    "audit.event_ok",
                    Some(&HashMap::from([
                        ("event".to_string(), event.event.clone()),
                        ("channel".to_string(), name.to_string()),
                    ])),
                );
                Ok(())
            }
            Err(e) => {
                auditlog::event(
                    &self.db,
                    "",
                    "",
                    "error",
                    "audit.event_fail",
                    Some(&HashMap::from([
                        ("event".to_string(), event.event.clone()),
                        ("error".to_string(), format!("{name}: {e}")),
                    ])),
                );
                Err(e)
            }
        }
    }

    fn notification_template(&self) -> String {
        self.config
            .get_string_no_write(config::NOTIFICATION_TEMPLATE_KEY, DEFAULT_NOTIFICATION_TEMPLATE)
    }

    fn stored_channels(&self, kind: &str) -> Result<Vec<String>, String> {
        if self
            .config
            .get_value(config::NOTIFICATION_ROUTES_KEY)
            .ok()
            .flatten()
            .is_none()
        {
            self.ensure_routes()?;
        }
        let Some(raw) = self
            .config
            .get_value(config::NOTIFICATION_ROUTES_KEY)
            .ok()
            .flatten()
        else {
            return Ok(Vec::new());
        };
        let routes: HashMap<String, Vec<String>> =
            serde_json::from_value(raw).map_err(|e| e.to_string())?;
        Ok(routes.get(kind).cloned().unwrap_or_default())
    }

    fn enqueue_digest(self: &Arc<Self>, event: EventMessage, window: Duration) {
        let key = format!(
            "{}\0{}\0{}\0{}",
            event.kind, event.event, event.message, event.emoji
        );
        let mut start = false;
        {
            let mut g = self.digests.lock().unwrap();
            let batch = g.entry(key.clone()).or_insert_with(|| {
                start = true;
                let mut base = event.clone();
                base.clients.clear();
                DigestBatch {
                    event: base,
                    seen: HashSet::new(),
                    timer: None,
                }
            });
            for c in &event.clients {
                let id = if !c.uuid.trim().is_empty() {
                    c.uuid.trim().to_string()
                } else {
                    c.name.trim().to_string()
                };
                if !id.is_empty() && !batch.seen.insert(id) {
                    continue;
                }
                batch.event.clients.push(c.clone());
            }
            if event.time > batch.event.time {
                batch.event.time = event.time;
            }
        }
        if start {
            let svc = Arc::clone(self);
            let k = key.clone();
            let handle = tokio::spawn(async move {
                tokio::time::sleep(window).await;
                svc.flush_digest_key(&k).await;
            });
            let mut g = self.digests.lock().unwrap();
            if let Some(b) = g.get_mut(&key) {
                b.timer = Some(handle);
            } else {
                handle.abort();
            }
        }
    }

    async fn flush_digest_key(&self, key: &str) {
        let batch = { self.digests.lock().unwrap().remove(key) };
        let Some(mut b) = batch else {
            return;
        };
        b.timer = None;
        let enabled = self
            .config
            .get_bool_no_write(config::NOTIFICATION_ENABLED_KEY, false);
        if !enabled {
            return;
        }
        let channels = match self.stored_channels(&b.event.kind) {
            Ok(c) if !c.is_empty() => c,
            _ => return,
        };
        let template = self.notification_template();
        if let Err(e) = self.deliver_prepared(&b.event, &channels, &template).await {
            log::error(
                "message-sender",
                &format!("Failed to send batched {}: {e}", b.event.event),
            );
        }
    }

    pub async fn flush_digest_batches(&self) {
        let keys: Vec<String> = {
            let mut g = self.digests.lock().unwrap();
            for b in g.values_mut() {
                if let Some(h) = b.timer.take() {
                    h.abort();
                }
            }
            g.keys().cloned().collect()
        };
        for k in keys {
            self.flush_digest_key(&k).await;
        }
    }

    async fn deliver_prepared(
        &self,
        event: &EventMessage,
        channels: &[String],
        template: &str,
    ) -> Result<(), String> {
        let mut failures = Vec::new();
        let mut sent = 0usize;
        for name in channels {
            match self.deliver_to(name, event, template).await {
                Ok(()) => {
                    sent += 1;
                    auditlog::event(
                        &self.db,
                        "",
                        "",
                        "info",
                        "audit.event_ok",
                        Some(&HashMap::from([
                            ("event".to_string(), event.event.clone()),
                            ("channel".to_string(), name.clone()),
                        ])),
                    );
                }
                Err(e) => {
                    failures.push(format!("{name}: {e}"));
                    auditlog::event(
                        &self.db,
                        "",
                        "",
                        "error",
                        "audit.event_fail",
                        Some(&HashMap::from([
                            ("event".to_string(), event.event.clone()),
                            ("error".to_string(), format!("{name}: {e}")),
                        ])),
                    );
                    log::error(
                        "message-sender",
                        &format!("Failed to send {} via {name}: {e}", event.event),
                    );
                }
            }
        }
        if sent == 0 && !failures.is_empty() {
            Err(failures.join("; "))
        } else {
            Ok(())
        }
    }

    async fn deliver_to(
        &self,
        name: &str,
        event: &EventMessage,
        template: &str,
    ) -> Result<(), String> {
        let provider = {
            let existing = self.providers.lock().unwrap().get(name).cloned();
            match existing {
                Some(p) => p,
                None => {
                    let row = self
                        .get_provider_config_by_name(name)?
                        .ok_or_else(|| format!("message sender provider not found: {name}"))?;
                    self.load_provider(name, &row.addition).await?;
                    self.providers
                        .lock()
                        .unwrap()
                        .get(name)
                        .cloned()
                        .ok_or_else(|| format!("message sender {name} is not loaded"))?
                }
            }
        };

        let rendered = parse_template(template, event);
        let mut last_err = String::new();
        for _ in 0..3 {
            let res = match &provider {
                LoadedProvider::Empty => Err(
                    "you are using an empty message sender, please check your configuration"
                        .to_string(),
                ),
                LoadedProvider::Email(cfg) => {
                    send_email(cfg, &rendered, &event.event).await
                }
                LoadedProvider::Telegram(cfg) => {
                    send_telegram(&self.http, cfg, &rendered, &event.event).await
                }
                LoadedProvider::Bark(cfg) => {
                    send_bark(&self.http, cfg, &rendered, &event.event).await
                }
                LoadedProvider::ServerChan3(cfg) => {
                    send_serverchan3(&self.http, cfg, &rendered, &event.event).await
                }
                LoadedProvider::ServerChanTurbo(cfg) => {
                    send_serverchanturbo(&self.http, cfg, &rendered, &event.event).await
                }
                LoadedProvider::Webhook(cfg) => {
                    send_webhook(&self.http, cfg, &rendered, &event.event).await
                }
                LoadedProvider::JavaScript(cfg) => {
                    let fallback = fallback_js_message(event);
                    let ev_json = serde_json::to_value(event).unwrap_or(Value::Null);
                    self.helper
                        .call(
                            "js_sender.send",
                            json!({
                                "script": cfg.script,
                                "mode": "event",
                                "message": fallback,
                                "title": event.event,
                                "event_payload": ev_json,
                            }),
                        )
                        .await
                        .map(|_| ())
                }
            };
            match res {
                Ok(()) => return Ok(()),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }
}

fn item(
    name: &str,
    required: bool,
    field_type: &str,
    options: &str,
    default: &str,
    help: &str,
) -> ConfigItemMeta {
    ConfigItemMeta {
        name: name.to_string(),
        required,
        field_type: field_type.to_string(),
        options: options.to_string(),
        default: default.to_string(),
        help: help.to_string(),
    }
}

fn is_digestible_kind(kind: &str) -> bool {
    matches!(
        kind.trim(),
        KIND_OFFLINE
            | KIND_ONLINE
            | KIND_LOAD
            | KIND_TRAFFIC
            | KIND_EXPIRE
            | KIND_RENEW
            | KIND_PING_LOSS
            | KIND_PING_LATENCY
            | KIND_RETURN_ROUTE
            | KIND_MAINLAND_REACHABILITY
    )
}

pub fn parse_template(template: &str, event: &EventMessage) -> String {
    let client_names: Vec<String> = event
        .clients
        .iter()
        .map(|c| {
            if c.name.trim().is_empty() {
                c.uuid.clone()
            } else {
                c.name.clone()
            }
        })
        .collect();
    let joined_clients = client_names.join(", ");
    let ts = event
        .time
        .with_timezone(&Utc)
        .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
    template
        .replace("{{event}}", &event.event)
        .replace("{{client}}", &joined_clients)
        .replace("{{time}}", &ts)
        .replace("{{message}}", &event.message)
        .replace("{{emoji}}", &event.emoji)
}

fn fallback_js_message(event: &EventMessage) -> String {
    let ts = event
        .time
        .with_timezone(&Utc)
        .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
    if event.clients.is_empty() {
        return format!(
            "{}{}{}\nEvent: {}\nMessage: {}\nTime: {}",
            event.emoji, event.emoji, event.emoji, event.event, event.message, ts
        );
    }
    let names: Vec<String> = event
        .clients
        .iter()
        .map(|c| {
            if c.name.is_empty() {
                c.uuid.clone()
            } else {
                c.name.clone()
            }
        })
        .collect();
    format!(
        "{}{}{}\nEvent: {}\nClients: [{}]\nMessage: {}\nTime: {}",
        event.emoji,
        event.emoji,
        event.emoji,
        event.event,
        names.join(" "),
        event.message,
        ts
    )
}

// --- Individual Senders ---

async fn send_telegram(
    http: &reqwest::Client,
    cfg: &TelegramConfig,
    message: &str,
    title: &str,
) -> Result<(), String> {
    let full = if title.is_empty() {
        message.to_string()
    } else {
        format!("<b>{title}</b>\n{message}")
    };
    if full.is_empty() {
        return Err("message is empty".to_string());
    }
    let endpoint = format!("{}{}/sendMessage", cfg.endpoint, cfg.bot_token);
    let mut form = vec![
        ("chat_id", cfg.chat_id.as_str()),
        ("text", full.as_str()),
        ("parse_mode", "HTML"),
    ];
    if !cfg.message_thread_id.is_empty() {
        form.push(("message_thread_id", cfg.message_thread_id.as_str()));
    }
    let resp = http
        .post(&endpoint)
        .form(&form)
        .send()
        .await
        .map_err(|e| format!("failed to send message: {e}"))?;
    let status = resp.status();
    let body: Value = resp
        .json()
        .await
        .map_err(|e| format!("failed to decode response: {e}"))?;
    let ok = body.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let desc = body
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !status.is_success() {
        if !desc.is_empty() {
            return Err(format!("telegram API error: {desc}"));
        }
        return Err(format!(
            "telegram API returned non-OK status: {}",
            status.as_u16()
        ));
    }
    if !ok {
        return Err(format!("telegram API error: {desc}"));
    }
    Ok(())
}

async fn send_bark(
    http: &reqwest::Client,
    cfg: &BarkConfig,
    message: &str,
    title: &str,
) -> Result<(), String> {
    if cfg.device_key.is_empty() {
        return Err("device key is required".to_string());
    }
    if message.is_empty() {
        return Err("message is empty".to_string());
    }
    let mut payload = serde_json::Map::new();
    payload.insert("body".into(), Value::String(message.to_string()));
    payload.insert("device_key".into(), Value::String(cfg.device_key.clone()));
    if !title.is_empty() {
        payload.insert("title".into(), Value::String(title.to_string()));
    }
    if !cfg.icon.is_empty() {
        payload.insert("icon".into(), Value::String(cfg.icon.clone()));
    }
    if !cfg.level.is_empty() {
        payload.insert("level".into(), Value::String(cfg.level.clone()));
    }
    let server = if cfg.server_url.is_empty() {
        "https://api.day.app"
    } else {
        cfg.server_url.trim_end_matches('/')
    };
    let url = format!("{server}/push");
    let resp = http
        .post(&url)
        .json(&Value::Object(payload))
        .send()
        .await
        .map_err(|e| format!("failed to send request: {e}"))?;
    let status = resp.status();
    if status.as_u16() != 200 {
        return Err(format!(
            "bark API returned non-OK status: {}",
            status.as_u16()
        ));
    }
    if let Ok(v) = resp.json::<Value>().await {
        let code = v.get("code").and_then(Value::as_i64).unwrap_or(200);
        if code != 200 {
            let msg = v.get("message").and_then(Value::as_str).unwrap_or("");
            return Err(format!("bark API error (code: {code}): {msg}"));
        }
    }
    Ok(())
}

async fn send_serverchan3(
    http: &reqwest::Client,
    cfg: &ServerChan3Config,
    message: &str,
    title: &str,
) -> Result<(), String> {
    let api_url = cfg.api_url.trim();
    if api_url.is_empty() {
        return Err("未配置 Server酱³ 接口地址(api_url)".to_string());
    }
    let final_title = title.trim();
    let final_msg = message.trim();
    if final_title.is_empty() && final_msg.is_empty() {
        return Err("serverchan3: 标题与正文均为空".to_string());
    }
    let mut payload = serde_json::Map::new();
    payload.insert("title".into(), Value::String(final_title.to_string()));
    payload.insert("desp".into(), Value::String(final_msg.to_string()));
    let cleaned_tags: Vec<&str> = cfg
        .tags
        .split('|')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .collect();
    if !cleaned_tags.is_empty() {
        payload.insert("tags".into(), Value::String(cleaned_tags.join("|")));
    }
    let resp = http
        .post(api_url)
        .json(&Value::Object(payload))
        .send()
        .await
        .map_err(|e| format!("发送请求失败: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        let txt = resp.text().await.unwrap_or_default();
        let t = txt.trim();
        if t.is_empty() {
            return Err(format!("接口返回非 2xx 状态码: {}", status.as_u16()));
        }
        return Err(format!(
            "接口返回非 2xx 状态码: {}，响应: {t}",
            status.as_u16()
        ));
    }
    Ok(())
}

async fn send_serverchanturbo(
    http: &reqwest::Client,
    cfg: &ServerChanTurboConfig,
    message: &str,
    title: &str,
) -> Result<(), String> {
    let api_url = cfg.api_url.trim();
    if api_url.is_empty() {
        return Err("未配置 Server酱 Turbo 接口地址(api_url)".to_string());
    }
    let final_title = title.trim();
    let final_msg = message.trim();
    if final_title.is_empty() && final_msg.is_empty() {
        return Err("serverchanturbo: 标题与正文均为空".to_string());
    }
    let mut payload = serde_json::Map::new();
    payload.insert("title".into(), Value::String(final_title.to_string()));
    payload.insert("desp".into(), Value::String(final_msg.to_string()));
    if !cfg.channel.trim().is_empty() {
        payload.insert("channel".into(), Value::String(cfg.channel.trim().to_string()));
    }
    if cfg.noip.trim() == "1" {
        payload.insert("noip".into(), Value::String("1".to_string()));
    }
    if !cfg.openid.trim().is_empty() {
        payload.insert("openid".into(), Value::String(cfg.openid.trim().to_string()));
    }
    let resp = http
        .post(api_url)
        .json(&Value::Object(payload))
        .send()
        .await
        .map_err(|e| format!("serverchanturbo: 发送请求失败: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        let txt = resp.text().await.unwrap_or_default();
        let t = txt.trim();
        if t.is_empty() {
            return Err(format!(
                "serverchanturbo: 接口返回非 2xx 状态码: {}",
                status.as_u16()
            ));
        }
        return Err(format!(
            "serverchanturbo: 接口返回非 2xx 状态码: {}，响应: {t}",
            status.as_u16()
        ));
    }
    Ok(())
}

async fn send_webhook(
    http: &reqwest::Client,
    cfg: &WebhookConfig,
    message: &str,
    title: &str,
) -> Result<(), String> {
    if cfg.url.is_empty() {
        return Err("webhook URL is not configured".to_string());
    }
    let method = if cfg.method.trim().is_empty() {
        "GET".to_string()
    } else {
        cfg.method.trim().to_ascii_uppercase()
    };
    let mut builder = match method.as_str() {
        "POST" => {
            let ct = if cfg.content_type.is_empty() {
                "application/json"
            } else {
                cfg.content_type.as_str()
            };
            let body = if ct.to_ascii_lowercase().contains("application/json") {
                cfg.body
                    .replace("{{message}}", &json_unicode_escape_string(message))
                    .replace("{{title}}", &json_unicode_escape_string(title))
            } else {
                cfg.body
                    .replace("{{message}}", message)
                    .replace("{{title}}", title)
            };
            http.post(&cfg.url)
                .header(reqwest::header::CONTENT_TYPE, ct)
                .body(body)
        }
        "GET" => {
            let resolved = cfg
                .url
                .replace("{{message}}", message)
                .replace("{{title}}", title);
            let parsed = url::Url::parse(&resolved).map_err(|e| format!("invalid URL: {e}"))?;
            http.get(parsed)
        }
        other => return Err(format!("unsupported HTTP method: {other}")),
    };
    if !cfg.headers.trim().is_empty() {
        if let Ok(headers) = serde_json::from_str::<HashMap<String, String>>(&cfg.headers) {
            for (k, v) in headers {
                builder = builder.header(&k, &v);
            }
        }
    }
    if !cfg.username.is_empty() && !cfg.password.is_empty() {
        builder = builder.basic_auth(&cfg.username, Some(&cfg.password));
    }
    let resp = builder
        .send()
        .await
        .map_err(|e| format!("failed to send webhook request: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(format!(
            "webhook request failed with status {}: {body}",
            status.as_u16()
        ));
    }
    Ok(())
}

fn json_unicode_escape_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\u0022"),
            '\\' => out.push_str("\\u005C"),
            '\x08' => out.push_str("\\u0008"),
            '\x0C' => out.push_str("\\u000C"),
            '\n' => out.push_str("\\u000A"),
            '\r' => out.push_str("\\u000D"),
            '\t' => out.push_str("\\u0009"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

async fn send_email(cfg: &EmailConfig, message: &str, title: &str) -> Result<(), String> {
    if cfg.host.is_empty()
        || cfg.sender.is_empty()
        || cfg.username.is_empty()
        || cfg.password.is_empty()
        || cfg.receiver.is_empty()
    {
        return Err("email sending is not fully configured".to_string());
    }
    let (sender_addr, sender_header) = parse_email_addr(&cfg.sender);
    let mut rcpt_addrs = Vec::new();
    let mut rcpt_headers = Vec::new();
    for part in cfg.receiver.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        let (addr, hdr) = parse_email_addr(p);
        if let Ok(parsed) = Address::from_str(&addr) {
            rcpt_addrs.push(parsed);
            rcpt_headers.push(hdr);
        }
    }
    if rcpt_addrs.is_empty() {
        return Err("no valid recipient address parsed".to_string());
    }
    let from = Address::from_str(&sender_addr)
        .map_err(|e| format!("invalid sender address {sender_addr:?}: {e}"))?;
    let envelope = Envelope::new(Some(from), rcpt_addrs)
        .map_err(|e| format!("failed to build SMTP envelope: {e}"))?;

    let encoded_subject = encode_rfc2047_q(title);
    let qp_body = encode_quoted_printable(message.as_bytes());
    let trimmed = message.trim();
    let lower = trimmed.to_ascii_lowercase();
    let content_type = if lower.contains("<html")
        || lower.contains("<!doctype")
        || (trimmed.contains("<div") && trimmed.contains("</div>"))
    {
        "text/html; charset=UTF-8"
    } else {
        "text/plain; charset=UTF-8"
    };
    let now = Utc::now();
    let date_hdr = now.to_rfc2822();
    let msg_id = format!("<{}@{}>", now.timestamp_nanos_opt().unwrap_or(0), cfg.host);
    let full_msg = format!(
        "To: {}\r\nFrom: {}\r\nSubject: {}\r\nMIME-Version: 1.0\r\nContent-Type: {}\r\nContent-Transfer-Encoding: quoted-printable\r\nDate: {}\r\nMessage-ID: {}\r\n\r\n{}",
        rcpt_headers.join(", "),
        sender_header,
        encoded_subject,
        content_type,
        date_hdr,
        msg_id,
        qp_body
    );

    let port = if cfg.port > 0 && cfg.port <= 65535 {
        cfg.port as u16
    } else {
        587
    };
    let tls_params = TlsParameters::new(cfg.host.clone())
        .map_err(|e| format!("failed to configure TLS parameters: {e}"))?;
    let tls = if cfg.use_ssl {
        if port == 465 {
            Tls::Wrapper(tls_params)
        } else {
            Tls::Required(tls_params)
        }
    } else {
        Tls::Opportunistic(tls_params)
    };
    let auth_mechs = if cfg.use_login_auth {
        vec![Mechanism::Login]
    } else {
        vec![Mechanism::Plain]
    };

    let mailer = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&cfg.host)
        .port(port)
        .credentials(Credentials::new(cfg.username.clone(), cfg.password.clone()))
        .authentication(auth_mechs)
        .tls(tls)
        .timeout(Some(Duration::from_secs(30)))
        .build();

    mailer
        .send_raw(&envelope, full_msg.as_bytes())
        .await
        .map_err(|e| format!("failed to send email: {e}"))?;
    Ok(())
}

fn parse_email_addr(raw: &str) -> (String, String) {
    let trimmed = raw.trim();
    if let (Some(lt), Some(gt)) = (trimmed.find('<'), trimmed.rfind('>')) {
        if lt < gt {
            let addr = trimmed[lt + 1..gt].trim().to_string();
            return (addr, trimmed.to_string());
        }
    }
    (trimmed.to_string(), trimmed.to_string())
}

fn encode_rfc2047_q(input: &str) -> String {
    if input.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return input.to_string();
    }
    let mut out = String::from("=?UTF-8?Q?");
    for b in input.as_bytes() {
        match *b {
            b' ' => out.push('_'),
            b'!'..=b'~' if *b != b'=' && *b != b'?' && *b != b'_' => out.push(*b as char),
            _ => out.push_str(&format!("={b:02X}")),
        }
    }
    out.push_str("?=");
    out
}

fn encode_quoted_printable(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len() + input.len() / 4);
    let mut line_len = 0usize;
    for (i, &b) in input.iter().enumerate() {
        if b == b'\n' {
            out.push_str("\r\n");
            line_len = 0;
            continue;
        }
        if b == b'\r' {
            continue;
        }
        let next_is_eol = input
            .get(i + 1)
            .map(|&n| n == b'\n' || n == b'\r')
            .unwrap_or(true);
        let needs_escape = b == b'='
            || b < 0x20
            || b > 0x7E
            || ((b == b' ' || b == b'\t') && next_is_eol);
        let token = if needs_escape {
            format!("={b:02X}")
        } else {
            (b as char).to_string()
        };
        if line_len + token.len() > 75 {
            out.push_str("=\r\n");
            line_len = 0;
        }
        out.push_str(&token);
        line_len += token.len();
    }
    out
}
