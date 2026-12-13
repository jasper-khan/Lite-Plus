use std::collections::{BTreeMap, HashMap, HashSet};

use chrono::{Duration, Utc};
use rusqlite::{params, types::Value as SqlValue};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::database::dbcore::{format_db_time, parse_db_time, DbCore};
use crate::database::models::LogEntry;
use crate::utils::log;

pub fn write_log(db: &DbCore, ip: &str, uuid: &str, message: &str, msg_type: &str) {
    let now = format_db_time(Utc::now());
    if let Err(err) = db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO logs (ip, uuid, message, msg_type, time) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![ip, uuid, message, msg_type, now],
        )?;
        Ok(())
    }) {
        log::error(
            "audit",
            &format!("failed to persist audit event type={msg_type}: {err}"),
        );
    }
}

pub fn event(
    db: &DbCore,
    ip: &str,
    actor: &str,
    msg_type: &str,
    key: &str,
    params_map: Option<&HashMap<String, String>>,
) {
    let msg = format_event_message(key, params_map);
    write_log(db, ip, actor, &msg, msg_type);
}

pub fn event_pairs(
    db: &DbCore,
    ip: &str,
    actor: &str,
    msg_type: &str,
    key: &str,
    pairs: &[(&str, &str)],
) {
    if pairs.is_empty() {
        event(db, ip, actor, msg_type, key, None);
    } else {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        event(db, ip, actor, msg_type, key, Some(&map));
    }
}

pub fn format_event_message(key: &str, params_map: Option<&HashMap<String, String>>) -> String {
    #[derive(Serialize)]
    struct Payload<'a> {
        k: &'a str,
        #[serde(skip_serializing_if = "BTreeMap::is_empty")]
        p: BTreeMap<String, String>,
        #[serde(skip_serializing_if = "String::is_empty")]
        s: String,
    }
    let mut ordered = BTreeMap::new();
    let empty = HashMap::new();
    let p_ref = params_map.unwrap_or(&empty);
    for (k, v) in p_ref {
        ordered.insert(k.clone(), v.clone());
    }
    let payload = Payload {
        k: key,
        p: ordered,
        s: search_text(key, p_ref),
    };
    serde_json::to_string(&payload).unwrap_or_else(|_| key.to_string())
}

pub fn remove_old_logs(db: &DbCore) {
    let threshold = format_db_time(Utc::now() - Duration::days(30));
    if let Err(err) = db.with_conn(|conn| {
        conn.execute("DELETE FROM logs WHERE time < ?1", params![threshold])?;
        Ok(())
    }) {
        log::error("audit", &format!("Failed to remove old logs: {err}"));
    }
}

#[derive(Debug, Clone)]
pub struct AdminLogQuery {
    pub limit: i64,
    pub page: i64,
    pub types: Vec<String>,
    pub days: Vec<String>,
    pub search: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminLogFilterOption {
    pub value: String,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AdminLogFacets {
    pub types: Vec<AdminLogFilterOption>,
    pub days: Vec<AdminLogFilterOption>,
}

pub fn parse_csv(raw: &str) -> Vec<String> {
    if raw.trim().is_empty() {
        return Vec::new();
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for part in raw.split(',') {
        let p = part.trim();
        if p.is_empty() || !seen.insert(p.to_string()) {
            continue;
        }
        out.push(p.to_string());
    }
    out
}

pub fn escape_like(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

pub fn query_admin_logs(
    db: &DbCore,
    q: &AdminLogQuery,
) -> Result<(Vec<LogEntry>, i64, AdminLogFacets), String> {
    let mut where_clauses: Vec<String> = Vec::new();
    let mut sql_params: Vec<SqlValue> = Vec::new();

    if !q.types.is_empty() {
        let placeholders = vec!["?"; q.types.len()].join(",");
        where_clauses.push(format!("msg_type IN ({placeholders})"));
        for t in &q.types {
            sql_params.push(SqlValue::Text(t.clone()));
        }
    }
    if !q.days.is_empty() {
        let placeholders = vec!["?"; q.days.len()].join(",");
        where_clauses.push(format!("date(time) IN ({placeholders})"));
        for d in &q.days {
            sql_params.push(SqlValue::Text(d.clone()));
        }
    }
    let search = q.search.trim();
    if !search.is_empty() {
        let like = format!("%{}%", escape_like(search));
        where_clauses.push(r#"(ip LIKE ? ESCAPE '\' OR message LIKE ? ESCAPE '\')"#.to_string());
        sql_params.push(SqlValue::Text(like.clone()));
        sql_params.push(SqlValue::Text(like));
    }

    let where_sql = if where_clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", where_clauses.join(" AND "))
    };
    let offset = (q.page - 1) * q.limit;

    db.with_conn(|conn| {
        let count_sql = format!("SELECT COUNT(*) FROM logs{where_sql}");
        let total: i64 =
            conn.query_row(&count_sql, rusqlite::params_from_iter(sql_params.iter()), |r| {
                r.get(0)
            })?;

        let mut list_params = sql_params.clone();
        list_params.push(SqlValue::Integer(q.limit));
        list_params.push(SqlValue::Integer(offset));
        let list_sql = format!(
            "SELECT id, ip, uuid, message, msg_type, time FROM logs{where_sql} ORDER BY time DESC, id DESC LIMIT ? OFFSET ?"
        );
        let mut stmt = conn.prepare(&list_sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(list_params.iter()), |r| {
            Ok(LogEntry {
                id: Some(r.get(0)?),
                ip: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                uuid: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                message: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                msg_type: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                time: parse_db_time(r.get::<_, Option<String>>(5)?),
            })
        })?;
        let mut logs = Vec::new();
        for row in rows {
            logs.push(row?);
        }

        let mut types = Vec::new();
        {
            let mut st = conn.prepare(
                "SELECT msg_type AS value, COUNT(*) AS count FROM logs WHERE msg_type <> '' GROUP BY msg_type ORDER BY count DESC, msg_type",
            )?;
            let r = st.query_map([], |row| {
                Ok(AdminLogFilterOption {
                    value: row.get(0)?,
                    count: row.get(1)?,
                })
            })?;
            for item in r {
                types.push(item?);
            }
        }
        let mut days = Vec::new();
        {
            let mut st = conn.prepare(
                "SELECT date(time) AS value, COUNT(*) AS count FROM logs WHERE date(time) IS NOT NULL GROUP BY date(time) ORDER BY value DESC",
            )?;
            let r = st.query_map([], |row| {
                Ok(AdminLogFilterOption {
                    value: row.get(0)?,
                    count: row.get(1)?,
                })
            })?;
            for item in r {
                days.push(item?);
            }
        }

        Ok((logs, total, AdminLogFacets { types, days }))
    })
}

#[derive(Debug, Clone)]
pub struct SettingChange {
    pub key: String,
    pub params: HashMap<String, String>,
}

const SECRET_SETTING_KEYS: &[&str] = &[
    "api_key",
    "cloudflare_tunnel_token",
    "metric_db_dsn",
    "tempory_share_token",
];

const LONG_SETTING_KEYS: &[&str] = &[
    "custom_head",
    "custom_body",
    "notification_template",
    "notification_routes",
];

const IGNORED_SETTING_KEYS: &[&str] = &[
    "metric_db_driver",
    "metric_migration_target",
    "metric_store_enabled",
    "metric_downsampling_enabled",
    "session_ttl_capped_v1",
    "tempory_share_token_expire_at",
    "notification_routes_migrated",
];

pub fn setting_changes(before: &Map<String, Value>, next: &Map<String, Value>) -> Vec<SettingChange> {
    if next.is_empty() {
        return Vec::new();
    }
    let mut keys: Vec<&String> = next.keys().collect();
    keys.sort();

    let mut out = Vec::new();
    for key in keys {
        if IGNORED_SETTING_KEYS.contains(&key.as_str()) {
            continue;
        }
        let old_val = before.get(key);
        let new_val = &next[key];
        if let Some(old) = old_val {
            if canonical_value(Some(old)) == canonical_value(Some(new_val)) {
                continue;
            }
        }
        out.push(describe_setting(key, old_val, new_val));
    }
    out
}

fn describe_setting(key: &str, old_val: Option<&Value>, new_val: &Value) -> SettingChange {
    let mut params = HashMap::new();
    params.insert("setting".to_string(), key.to_string());
    if SECRET_SETTING_KEYS.contains(&key) {
        let old_empty = old_val
            .map(|v| canonical_value(Some(v)).trim().is_empty())
            .unwrap_or(true);
        let new_empty = canonical_value(Some(new_val)).trim().is_empty();
        let action = if new_empty {
            "audit.secret_clear"
        } else if old_empty {
            "audit.secret_set"
        } else {
            "audit.secret_replace"
        };
        return SettingChange {
            key: action.to_string(),
            params,
        };
    }
    if LONG_SETTING_KEYS.contains(&key) {
        return SettingChange {
            key: "audit.text_update".to_string(),
            params,
        };
    }
    if let Some(next_on) = bool_value(new_val) {
        return SettingChange {
            key: if next_on {
                "audit.bool_on"
            } else {
                "audit.bool_off"
            }
            .to_string(),
            params,
        };
    }
    params.insert("from".to_string(), clip(&canonical_value(old_val)));
    params.insert("to".to_string(), clip(&canonical_value(Some(new_val))));
    SettingChange {
        key: "audit.value_change".to_string(),
        params,
    }
}

fn bool_value(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn canonical_value(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::Bool(b)) => if *b { "true" } else { "false" }.to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(u) = n.as_u64() {
                u.to_string()
            } else if let Some(f) = n.as_f64() {
                if f.is_finite() && f.fract() == 0.0 {
                    (f as i64).to_string()
                } else {
                    f.to_string()
                }
            } else {
                n.to_string()
            }
        }
        Some(other) => serde_json::to_string(other)
            .unwrap_or_default()
            .trim()
            .trim_matches('"')
            .to_string(),
    }
}

fn clip(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 80 {
        value.to_string()
    } else {
        let prefix: String = chars[..80].iter().collect();
        format!("{prefix}…")
    }
}

fn search_text(key: &str, params: &HashMap<String, String>) -> String {
    let Some(templates) = phrase_templates(key) else {
        return String::new();
    };
    let mut lines = Vec::with_capacity(4);
    for (lang, tmpl) in templates.iter().enumerate() {
        let rendered = fill(tmpl, &localized_params(lang, params));
        if !rendered.is_empty() {
            lines.push(rendered);
        }
    }
    lines.join("\n")
}

fn localized_params(lang: usize, params: &HashMap<String, String>) -> HashMap<String, String> {
    let mut out = params.clone();
    if let Some(setting) = params.get("setting").filter(|s| !s.is_empty()) {
        out.insert("setting".to_string(), setting_label(lang, setting).to_string());
        if let Some(v) = params.get("from") {
            out.insert("from".to_string(), display_value(lang, setting, v));
        }
        if let Some(v) = params.get("to") {
            out.insert("to".to_string(), display_value(lang, setting, v));
        }
    }
    if let Some(op) = params.get("operation").filter(|s| !s.is_empty()) {
        out.insert("operation".to_string(), file_op_label(lang, op).to_string());
    }
    if let Some(stack) = params.get("stack").filter(|s| !s.is_empty()) {
        if let Some(label) = dial_stack_label(lang, stack) {
            out.insert("stack".to_string(), label.to_string());
        }
    } else if let Some(name) = params.get("name").filter(|s| !s.is_empty()) {
        if let Some(label) = dial_stack_label(lang, name) {
            out.insert("name".to_string(), label.to_string());
        }
    }
    if let Some(status) = params.get("status").filter(|s| !s.is_empty()) {
        if let Some(label) = user_status_label(lang, status) {
            out.insert("status".to_string(), label.to_string());
        }
    }
    if let Some(raw) = params.get("settings").filter(|s| !s.is_empty()) {
        out.insert("name".to_string(), join_nodemgt_setting_labels(lang, raw));
    } else if let Some(name) = params.get("name").filter(|s| looks_like_nodemgt_settings(s)) {
        out.insert("name".to_string(), join_nodemgt_setting_labels(lang, name));
    }
    out
}

fn dial_stack_label(lang: usize, raw: &str) -> Option<&'static str> {
    let labels = match raw {
        "dual" => ["双栈", "Dual stack", "デュアルスタック", "雙棧"],
        "ipv4" => ["仅 IPv4", "IPv4 only", "IPv4 のみ", "僅 IPv4"],
        "ipv6" => ["仅 IPv6", "IPv6 only", "IPv6 のみ", "僅 IPv6"],
        "prefer_ipv4" => ["IPv4 优先", "Prefer IPv4", "IPv4 優先", "IPv4 優先"],
        "prefer_ipv6" => ["IPv6 优先", "Prefer IPv6", "IPv6 優先", "IPv6 優先"],
        _ => return None,
    };
    Some(labels[lang])
}

fn user_status_label(lang: usize, raw: &str) -> Option<&'static str> {
    let labels = match raw {
        "active" => ["启用", "Active", "有効", "啟用"],
        "disabled" => ["停用", "Disabled", "停止", "停用"],
        "expired" => ["到期", "Expired", "期限切れ", "到期"],
        _ => return None,
    };
    Some(labels[lang])
}

fn nodemgt_setting_label(lang: usize, key: &str) -> Option<&'static str> {
    let labels = match key {
        "clear_issuer" => ["签发管理", "Issuer management", "発行管理", "簽發管理"],
        "cf_api_token" => ["Cloudflare API Token", "Cloudflare API Token", "Cloudflare API Token", "Cloudflare API Token"],
        "acme_email" => ["ACME 邮箱", "ACME email", "ACME メール", "ACME 信箱"],
        "sub_listen_port" => ["监听端口", "Listen port", "待受ポート", "监听端口"],
        "sub_public_port" => ["反代端口", "Reverse-proxy port", "リバースプロキシポート", "反代端口"],
        "sub_path" => ["URL 路径", "URL path", "URL パス", "URL 路徑"],
        "sub_public_host" => ["对外地址", "Public host", "公開ホスト", "对外地址"],
        "sub_reuse_https" => ["复用内置 HTTPS", "Reuse built-in HTTPS", "内蔵 HTTPS を再利用", "復用內建 HTTPS"],
        "sub_publish_name" => ["下发订阅名称", "Publish subscription name", "購読名を配布", "下發訂閱名稱"],
        "sub_publish_userinfo" => ["下发流量和到期信息", "Publish usage and expiry", "通信量と期限を配布", "下發流量和到期資訊"],
        _ => return None,
    };
    Some(labels[lang])
}

fn looks_like_nodemgt_settings(raw: &str) -> bool {
    let raw = raw.trim();
    if raw.is_empty() {
        return false;
    }
    raw.split(',').all(|p| nodemgt_setting_label(0, p.trim()).is_some())
}

fn join_nodemgt_setting_labels(lang: usize, raw: &str) -> String {
    let labels: Vec<&str> = raw
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|p| nodemgt_setting_label(lang, p).unwrap_or(p))
        .collect();
    let sep = if lang == 1 { ", " } else { "、" };
    labels.join(sep)
}

fn display_value(lang: usize, setting: &str, raw: &str) -> String {
    const NONE_LABELS: [&str; 4] = ["无", "None", "なし", "無"];
    match setting {
        "https_listen" => raw.strip_prefix(':').unwrap_or(raw).to_string(),
        "geo_ip_provider" => match raw {
            "" | "empty" => NONE_LABELS[lang].to_string(),
            "mmdb" => "MaxMind".to_string(),
            "ip-api" => "ip-api.com".to_string(),
            "geojs" => "geojs.io".to_string(),
            "ipinfo" => "ipinfo.io".to_string(),
            _ => raw.to_string(),
        },
        "session_ttl_seconds" => format_ttl(lang, raw).unwrap_or_else(|| raw.to_string()),
        _ => raw.to_string(),
    }
}

fn format_ttl(lang: usize, raw: &str) -> Option<String> {
    let seconds: i64 = raw.parse().ok()?;
    if seconds <= 0 {
        return None;
    }
    if seconds % 86400 == 0 {
        const U: [&str; 4] = ["天", "d", "日", "天"];
        Some(format!("{}{}", seconds / 86400, U[lang]))
    } else if seconds % 3600 == 0 {
        const U: [&str; 4] = ["时", "h", "時間", "時"];
        Some(format!("{}{}", seconds / 3600, U[lang]))
    } else if seconds % 60 == 0 {
        const U: [&str; 4] = ["分", "m", "分", "分"];
        Some(format!("{}{}", seconds / 60, U[lang]))
    } else {
        None
    }
}

fn fill(template: &str, params: &HashMap<String, String>) -> String {
    let mut out = template.to_string();
    for (k, v) in params {
        out = out.replace(&format!("{{{{{k}}}}}"), v);
    }
    out
}

fn setting_label(lang: usize, key: &str) -> &str {
    let table: &[(&str, [&str; 4])] = &[
        ("admin_default_page_size", ["列表默认分页", "Default list pagination", "リストの既定ページ件数", "預設每頁筆數"]),
        ("allow_mcp", ["启用 MCP 代理", "Enable MCP Proxy", "MCP プロキシを有効にする", "啟用 MCP 服務"]),
        ("allow_remote_management", ["允许远程管理", "Allow remote management", "リモート管理を許可する", "啟用遠端管理"]),
        ("api_key", ["站点 API 密钥", "Site API key", "サイト API キー", "API 金鑰"]),
        ("auto_order_new_clients_by_region", ["新增服务器自动排序", "Auto-order new servers", "新規サーバーの自動並び替え", "新伺服器自動排列"]),
        ("cloudflare_tunnel_token", ["Cloudflare Tunnel 令牌", "Cloudflare Tunnel Token", "Cloudflare Tunnel トークン", "Cloudflare Tunnel Token"]),
        ("cors_allowed_origins", ["允许的 Origin", "Allowed origins", "許可する Origin", "允許的來源"]),
        ("cors_origin_check_enabled", ["CORS 跨域请求校验", "CORS origin check", "CORS オリジンチェック", "CORS 跨域請求驗證"]),
        ("custom_body", ["自定义 Body", "Custom body", "カスタム Body", "自訂 Body"]),
        ("custom_head", ["自定义 Head", "Custom head", "カスタム Head", "自訂 Head"]),
        ("description", ["站点描述", "Site Description", "サイトの説明", "網站描述"]),
        ("disable_password_login", ["禁止密码登录", "Disable password login", "パスワードログインを禁止", "停用密碼登入功能"]),
        ("expire_notification_enabled", ["是否启用过期提醒", "Enable Expiration Reminder", "期限切れ通知を有効にしますか", "啟用伺服器續訂提醒"]),
        ("expire_notification_lead_days", ["提前多少天开始提醒", "Days in Advance to Remind", "何日前から通知を開始しますか", "提早通知天數"]),
        ("geo_ip_enabled", ["启用地理位置信息", "Enable GeoIP", "地理位置情報を有効にする", "顯示地理位置資訊"]),
        ("geo_ip_provider", ["地理位置数据提供商", "GeoIP Provider", "地理位置データプロバイダー", "選擇 GeoIP 服務商"]),
        ("github_proxy", ["GitHub 代理", "GitHub proxy", "GitHub プロキシ", "GitHub Proxy"]),
        ("https_certificate_path", ["证书路径", "Certificate path", "証明書のパス", "憑證路徑"]),
        ("https_enabled", ["启用内置 HTTPS", "Enable built-in HTTPS", "内蔵 HTTPS を有効化", "啟用內建 HTTPS"]),
        ("https_listen", ["HTTPS 监听端口", "HTTPS listening port", "HTTPS 待受ポート", "HTTPS 監聽 Port"]),
        ("https_private_key_path", ["私钥路径", "Private key path", "秘密鍵のパス", "私鑰路徑"]),
        ("https_redirect_http", ["HTTP 自动跳转 HTTPS", "Redirect HTTP to HTTPS", "HTTP から HTTPS へ自動転送", "HTTP 自動轉址至 HTTPS"]),
        ("login_notification", ["登录通知", "Login Notification", "ログイン通知", "登入提醒"]),
        ("mcp_default_duration_minutes", ["默认授权时长", "Default duration", "デフォルト期間", "預設授權時效"]),
        ("mcp_max_concurrency", ["每次授权最大并发", "Max concurrent operations per authorization", "承認あたりの最大同時実行数", "單次授權最多可同時執行"]),
        ("mcp_max_duration_minutes", ["最长授权时长", "Maximum duration", "最大期間", "授權時效上限"]),
        ("metric_db_dsn", ["连接串（DSN）", "Connection string (DSN)", "接続文字列（DSN）", "連線字串（DSN）"]),
        ("metric_max_idle_conns", ["最大空闲连接数", "Max idle connections", "最大アイドル接続数", "最大閒置連線數"]),
        ("metric_max_open_conns", ["最大连接数", "Max open connections", "最大接続数", "最大連線數"]),
        ("metric_table_prefix", ["表名前缀", "Table prefix", "テーブル接頭辞", "資料表 Prefix"]),
        ("notification_digest_enabled", ["告警汇总推送", "Alert batching", "通知のまとめ送信", "聚合同類警報通知"]),
        ("notification_digest_seconds", ["汇总时间", "Batch window", "まとめ時間", "聚合等待時間"]),
        ("notification_enabled", ["开启通知", "Enable Notifications", "通知を有効にする", "啟用通知"]),
        ("notification_method", ["通知渠道", "Delivery Method", "通知チャネル", "通知管道"]),
        ("notification_routes", ["告警渠道", "Alert channels", "通知先", "通知管道"]),
        ("notification_template", ["消息通知模板", "Notification template", "メッセージ通知テンプレート", "訊息通知範本"]),
        ("o_auth_enabled", ["启用单点登录", "Enable Single Sign-On", "シングルサインオンを有効にする", "啟用 SSO"]),
        ("o_auth_provider", ["单点登录提供商", "Single Sign-On Provider", "シングルサインオンプロバイダー", "SSO Provider"]),
        ("private_site", ["私有站点", "Private site", "プライベートサイト", "限制公開存取"]),
        ("script_domain", ["安装命令中的站点地址", "Site address in install commands", "インストールコマンドのサイトアドレス", "Agent 服務網址"]),
        ("send_ip_addr_to_guest", ["向访客显示部分IP地址", "Show partial IP address to guests", "ゲストに一部のIPアドレスを表示", "向訪客顯示部分 IP 位址"]),
        ("session_ttl_seconds", ["自动登出", "Auto sign-out", "自動サインアウト", "自動登出"]),
        ("sitename", ["站点名称", "Site Name", "サイト名", "網站名稱"]),
        ("tempory_share_token", ["临时分享", "Temporary Share", "一時的な共有", "訪客連結"]),
        ("theme", ["外观与主题", "Appearance & Themes", "外観とテーマ", "佈景主題"]),
        ("traffic_limit_percentage", ["流量用量", "Traffic Usage", "トラフィック使用量", "傳輸用量提醒"]),
        ("traffic_reminder_step", ["提醒幅度", "Reminder step", "継続通知の刻み", "提醒幅度"]),
        ("traffic_report_time", ["报告推送时间", "Report Delivery Time", "レポート送信時刻", "報告傳送時間"]),
        ("ws_allowed_origins", ["WebSocket Origin 允许列表", "WebSocket allowed origins", "WebSocket オリジン許可リスト", "WebSocket 來源允許清單"]),
        ("ws_origin_check_enabled", ["WebSocket Origin 校验", "WebSocket origin check", "WebSocket オリジンチェック", "WebSocket 來源驗證"]),
    ];
    for (k, labels) in table {
        if *k == key {
            return labels[lang];
        }
    }
    key
}

fn file_op_label(lang: usize, op: &str) -> &str {
    match op {
        "file.copy" => ["复制文件", "copy a file", "ファイルのコピー", "複製檔案"][lang],
        "file.create" => ["新建文件", "create a file", "ファイルの作成", "新增檔案"][lang],
        "file.delete" => ["删除文件", "delete a file", "ファイルの削除", "移除檔案"][lang],
        "file.mkdir" => ["新建文件夹", "create a folder", "フォルダの作成", "新增資料夾"][lang],
        "file.rename" => ["重命名文件", "rename a file", "ファイル名の変更", "重新命名檔案"][lang],
        "file.upload.start" => ["上传文件", "upload a file", "ファイルのアップロード", "上傳檔案"][lang],
        _ => op,
    }
}

pub fn has_phrase_template(key: &str) -> bool {
    phrase_templates(key).is_some()
}

fn phrase_templates(key: &str) -> Option<[&'static str; 4]> {
    Some(match key {
        "audit.avatar_remove" => ["移除了账户头像", "Removed the account avatar", "アカウント画像を削除しました", "已移除個人帳號圖像"],
        "audit.avatar_update" => ["更新了账户头像", "Updated the account avatar", "アカウント画像を更新しました", "已更新個人帳號圖像"],
        "audit.billing_ip" => ["记录了服务器「{{name}}」的 IP 变更费用 {{amount}} {{currency}}", "Recorded an IP change cost of {{amount}} {{currency}} for {{name}}", "サーバー「{{name}}」の IP 変更費用 {{amount}} {{currency}} を記録しました", "已計入伺服器「{{name}}」的 IP 變更費用 {{amount}} {{currency}}"],
        "audit.billing_once" => ["记录了服务器「{{name}}」的一次性费用 {{amount}} {{currency}}", "Recorded a one-time fee of {{amount}} {{currency}} for {{name}}", "サーバー「{{name}}」の一回限りの費用 {{amount}} {{currency}} を記録しました", "已計入伺服器「{{name}}」的單次費用 {{amount}} {{currency}}"],
        "audit.billing_reset" => ["记录了服务器「{{name}}」的流量重置费用 {{amount}} {{currency}}", "Recorded a traffic reset cost of {{amount}} {{currency}} for {{name}}", "サーバー「{{name}}」のトラフィックリセット費用 {{amount}} {{currency}} を記録しました", "已計入伺服器「{{name}}」的傳輸量重設費用 {{amount}} {{currency}}"],
        "audit.billing_void" => ["作废了账单记录 #{{id}}", "Voided billing entry #{{id}}", "請求記録 #{{id}} を無効にしました", "已作廢帳單記錄 #{{id}}"],
        "audit.bool_off" => ["关闭了「{{setting}}」", "Turned off {{setting}}", "「{{setting}}」をオフにしました", "已停用「{{setting}}」功能"],
        "audit.bool_on" => ["开启了「{{setting}}」", "Turned on {{setting}}", "「{{setting}}」をオンにしました", "已啟用「{{setting}}」功能"],
        "audit.client_create" => ["添加了服务器「{{name}}」", "Added server {{name}}", "サーバー「{{name}}」を追加しました", "已新增伺服器「{{name}}」"],
        "audit.client_delete" => ["删除了服务器「{{name}}」", "Deleted server {{name}}", "サーバー「{{name}}」を削除しました", "已移除伺服器「{{name}}」"],
        "audit.client_edit" => ["修改了服务器「{{name}}」", "Edited server {{name}}", "サーバー「{{name}}」を変更しました", "已更新伺服器「{{name}}」的資訊"],
        "audit.client_token_rotate" => ["更换了服务器「{{name}}」的连接令牌", "Rotated the connection token for {{name}}", "サーバー「{{name}}」の接続トークンを差し替えました", "已重設伺服器「{{name}}」Token"],
        "audit.client_token_view" => ["查看了服务器「{{name}}」的连接令牌", "Viewed the connection token for {{name}}", "サーバー「{{name}}」の接続トークンを表示しました", "已查詢伺服器「{{name}}」Token"],
        "audit.clipboard_batch_delete" => ["删除了 {{count}} 条命令剪贴板", "Deleted {{count}} command clipboard items", "コマンドクリップボードを {{count}} 件削除しました", "已移除 {{count}} 筆常用指令"],
        "audit.clipboard_create" => ["添加了命令剪贴板「{{name}}」", "Added command clipboard {{name}}", "コマンドクリップボード「{{name}}」を追加しました", "已新增常用指令「{{name}}」"],
        "audit.clipboard_delete" => ["删除了命令剪贴板「{{name}}」", "Deleted command clipboard {{name}}", "コマンドクリップボード「{{name}}」を削除しました", "已移除常用指令「{{name}}」"],
        "audit.clipboard_update" => ["修改了命令剪贴板「{{name}}」", "Updated command clipboard {{name}}", "コマンドクリップボード「{{name}}」を変更しました", "已更新常用指令「{{name}}」"],
        "audit.cloudflare_start" => ["启动了 Cloudflare Tunnel", "Started Cloudflare Tunnel", "Cloudflare Tunnel を起動しました", "已啟動 Cloudflare Tunnel"],
        "audit.cloudflare_stop" => ["停止了 Cloudflare Tunnel", "Stopped Cloudflare Tunnel", "Cloudflare Tunnel を停止しました", "已終止 Cloudflare Tunnel"],
        "audit.cloudflare_token_remove" => ["清除了 Cloudflare Tunnel 令牌", "Removed the Cloudflare Tunnel token", "Cloudflare Tunnel トークンを削除しました", "已移除 Cloudflare Tunnel Token"],
        "audit.dashboard_update" => ["更新了仪表盘设置", "Updated dashboard settings", "ダッシュボード設定を更新しました", "已更新主控台設定"],
        "audit.database_reclaim" => ["整理了数据库空间", "Reclaimed database space", "データベースの空き領域を回収しました", "已整理資料庫空間"],
        "audit.database_reclaim_error" => ["整理数据库空间时出现错误", "Database space reclaim finished with errors", "データベースの空き領域回収でエラーが発生しました", "整理資料庫空間時出現錯誤"],
        "audit.deployment_save" => ["保存了服务器「{{name}}」的安装配置", "Saved the install profile for {{name}}", "サーバー「{{name}}」のインストール設定を保存しました", "已儲存伺服器「{{name}}」的部署設定"],
        "audit.event_fail" => ["事件「{{event}}」通知发送失败：{{error}}", "Failed to send the notification for {{event}}: {{error}}", "イベント「{{event}}」の通知送信に失敗しました：{{error}}", "無法傳送事件「{{event}}」的通知，錯誤訊息：{{error}}"],
        "audit.event_ok" => ["已发送事件通知「{{event}}」", "Sent the notification for {{event}}", "イベント「{{event}}」の通知を送信しました", "已傳送事件通知「{{event}}」"],
        "audit.favicon_restore" => ["恢复了默认站点图标", "Restored the default site icon", "既定のサイトアイコンに戻しました", "已還原預設網站圖示"],
        "audit.favicon_upload" => ["更新了站点图标", "Updated the site icon", "サイトアイコンを更新しました", "已更新網站圖示"],
        "audit.firewall_adopt" => ["从主机导入了服务器「{{name}}」的防火墙规则", "Imported host firewall rules for {{name}}", "サーバー「{{name}}」のファイアウォール規則を取り込みました", "已從主機匯入伺服器「{{name}}」的防火牆規則"],
        "audit.firewall_install" => ["在服务器「{{name}}」上安装了 nftables", "Installed nftables on {{name}}", "サーバー「{{name}}」に nftables をインストールしました", "已在伺服器「{{name}}」安裝 nftables"],
        "audit.firewall_save" => ["保存了服务器「{{name}}」的防火墙规则", "Saved firewall rules for {{name}}", "サーバー「{{name}}」のファイアウォール規則を保存しました", "已儲存伺服器「{{name}}」的防火牆規則"],
        "audit.geoip_update" => ["更新了地理位置数据库", "Updated the GeoIP database", "地理位置データベースを更新しました", "已更新地理位置資料庫"],
        "audit.https_reload" => ["重新加载了内置 HTTPS 证书", "Reloaded the built-in HTTPS certificate", "内蔵 HTTPS 証明書を再読み込みしました", "已重新載入內建 HTTPS 憑證"],
        "audit.https_reuse_root" => ["内置 HTTPS 复用了根域名证书", "Built-in HTTPS reused the root domain certificate", "内蔵 HTTPS がルート証明書を再利用しました", "內建 HTTPS 已複用根網域憑證"],
        "audit.https_update" => ["更新了内置 HTTPS 设置", "Updated built-in HTTPS settings", "内蔵 HTTPS 設定を更新しました", "已更新內建 HTTPS 設定"],
        "audit.login_oauth" => ["通过单点登录", "Signed in with single sign-on", "シングルサインオンでログインしました", "使用 SSO 帳號登入"],
        "audit.login_passkey" => ["通过通行密钥登录", "Signed in with a passkey", "パスキーでログインしました", "使用通行密鑰登入"],
        "audit.login_password" => ["通过密码登录", "Signed in with a password", "パスワードでログインしました", "使用密碼登入"],
        "audit.logout" => ["退出了登录", "Signed out", "ログアウトしました", "已登出"],
        "audit.mcp_approve" => ["批准了 MCP 授权 {{id}}", "Approved MCP authorization {{id}}", "MCP 認可 {{id}} を承認しました", "已核准 MCP 授權 {{id}}"],
        "audit.mcp_approve_long" => ["批准了长期 MCP 授权 {{id}}，撤销前有效，记录到期 {{expires_at}}", "Approved long-term MCP authorization {{id}}, valid until revoked, recorded expiry {{expires_at}}", "長期 MCP 認可 {{id}} を承認しました。取り消すまで有効で、記録上の期限は {{expires_at}} です", "已核准長期 MCP 授權 {{id}}，撤銷前有效，記錄到期 {{expires_at}}"],
        "audit.mcp_deny" => ["拒绝了 MCP 授权 {{id}}", "Denied MCP authorization {{id}}", "MCP 認可 {{id}} を拒否しました", "已拒絕 MCP 授權 {{id}}"],
        "audit.mcp_terminal_close" => ["断开了服务器「{{name}}」的 MCP 终端，持续 {{duration}}", "Disconnected the MCP terminal for {{name}} after {{duration}}", "サーバー「{{name}}」の MCP ターミナルを切断しました（{{duration}}）", "已中斷伺服器「{{name}}」的 MCP 終端機，持續 {{duration}}"],
        "audit.mcp_terminal_open" => ["建立了服务器「{{name}}」的 MCP 终端", "Opened an MCP terminal for {{name}}", "サーバー「{{name}}」の MCP ターミナルを開始しました", "已建立伺服器「{{name}}」的 MCP 終端機"],
        "audit.mcp_update" => ["修改了 MCP 授权 {{id}}，全部服务器={{all_nodes}}，服务器={{targets}}，长期={{long_term}}，有效至 {{expires_at}}", "Updated MCP authorization {{id}}, all servers={{all_nodes}}, servers={{targets}}, long term={{long_term}}, valid until {{expires_at}}", "MCP 認可 {{id}} を更新しました。全サーバー={{all_nodes}}、サーバー={{targets}}、長期={{long_term}}、有効期限={{expires_at}}", "已更新 MCP 授權 {{id}}，所有伺服器：{{all_nodes}}，目標伺服器：{{targets}}，永久授權：{{long_term}}，有效期限：{{expires_at}}"],
        "audit.message_fail" => ["通知「{{title}}」发送失败：{{error}}", "Failed to send notification {{title}}: {{error}}", "通知「{{title}}」の送信に失敗しました：{{error}}", "無法傳送通知「{{title}}」：{{error}}"],
        "audit.message_ok" => ["已发送通知「{{title}}」", "Sent notification {{title}}", "通知「{{title}}」を送信しました", "已傳送通知「{{title}}」"],
        "audit.metric_cancel_migration" => ["取消了监控数据库迁移", "Cancelled the metrics database migration", "監視データベースの移行を取り消しました", "已取消監控資料庫遷移作業"],
        "audit.metric_definition" => ["更新了监控项「{{name}}」", "Updated metric {{name}}", "監視項目「{{name}}」を更新しました", "已更新監控項目「{{name}}」"],
        "audit.metric_init_fail" => ["初始化监控数据库失败：{{error}}", "Failed to initialize the metrics database: {{error}}", "監視データベースの初期化に失敗しました：{{error}}", "初始化監控資料庫出錯：{{error}}"],
        "audit.metric_oneshot_fail" => ["监控数据库迁移失败：{{error}}", "Metrics database migration failed: {{error}}", "監視データベースの移行に失敗しました：{{error}}", "無法遷移監控資料庫：{{error}}"],
        "audit.metric_start_migration" => ["开始迁移监控数据库", "Started the metrics database migration", "監視データベースの移行を開始しました", "開始遷移監控資料庫"],
        "audit.metric_startup_fail" => ["启动时迁移监控数据失败：{{error}}", "Metrics migration at startup failed: {{error}}", "起動時の監視データ移行に失敗しました：{{error}}", "啟動時遷移監控資料出錯：{{error}}"],
        "audit.mmdb_dir" => ["创建地理位置数据库目录失败：{{error}}", "Failed to create the GeoIP data directory: {{error}}", "地理位置データベースのディレクトリ作成に失敗しました：{{error}}", "無法建立地理位置資料庫目錄：{{error}}"],
        "audit.mmdb_download" => ["下载地理位置数据库失败：{{error}}", "Failed to download the GeoIP database: {{error}}", "地理位置データベースのダウンロードに失敗しました：{{error}}", "無法下載地理位置資料庫：{{error}}"],
        "audit.mmdb_init" => ["初始化地理位置数据库失败：{{error}}", "Failed to initialize the GeoIP database: {{error}}", "地理位置データベースの初期化に失敗しました：{{error}}", "無法初始化地理位置資料庫：{{error}}"],
        "audit.nodemgt_action" => ["节点管理操作「{{name}}」", "Node management action {{name}}", "ノード管理の操作「{{name}}」", "節點管理操作「{{name}}」"],
        "audit.nodemgt_assign" => ["给用户分配了套餐「{{name}}」", "Assigned plan {{name}}", "プラン「{{name}}」を割り当てました", "已為使用者分配方案「{{name}}」"],
        "audit.nodemgt_cert_auto_renew" => ["更新了证书「{{name}}」的自动续期", "Updated auto-renewal for certificate {{name}}", "証明書「{{name}}」の自動更新を変更しました", "已更新憑證「{{name}}」的自動續期"],
        "audit.nodemgt_cert_bind_file" => ["绑定了节点文件证书「{{name}}」", "Bound file certificate {{name}}", "ファイル証明書「{{name}}」を割り当てました", "已綁定節點檔案憑證「{{name}}」"],
        "audit.nodemgt_cert_delete" => ["删除了证书「{{name}}」", "Deleted certificate {{name}}", "証明書「{{name}}」を削除しました", "已移除憑證「{{name}}」"],
        "audit.nodemgt_cert_deploy_root" => ["下发了根证书到「{{name}}」", "Deployed the root certificate to {{name}}", "ルート証明書を「{{name}}」へ配信しました", "已下發根憑證到「{{name}}」"],
        "audit.nodemgt_cert_issue" => ["申请了证书「{{name}}」", "Issued certificate {{name}}", "証明書「{{name}}」を発行しました", "已申請憑證「{{name}}」"],
        "audit.nodemgt_chain_delete" => ["删除了转发「{{name}}」", "Deleted forwarding chain {{name}}", "転送「{{name}}」を削除しました", "已移除轉發「{{name}}」"],
        "audit.nodemgt_chain_upsert" => ["保存了转发「{{name}}」", "Saved forwarding chain {{name}}", "転送「{{name}}」を保存しました", "已儲存轉發「{{name}}」"],
        "audit.nodemgt_credential_issue" => ["给用户「{{name}}」签发了凭据", "Issued a credential for {{name}}", "ユーザー「{{name}}」の資格情報を発行しました", "已為使用者「{{name}}」簽發憑據"],
        "audit.nodemgt_credential_revoke" => ["吊销了用户「{{name}}」的凭据", "Revoked the credential for {{name}}", "ユーザー「{{name}}」の資格情報を取り消しました", "已吊銷使用者「{{name}}」的憑據"],
        "audit.nodemgt_credential_rotate" => ["更换了用户「{{name}}」的凭据", "Rotated the credential for {{name}}", "ユーザー「{{name}}」の資格情報を差し替えました", "已更換使用者「{{name}}」的憑據"],
        "audit.nodemgt_disable" => ["停用了用户", "Disabled a user", "ユーザーを無効にしました", "已停用使用者"],
        "audit.nodemgt_inbound_delete" => ["删除了入站「{{name}}」", "Deleted inbound {{name}}", "インバウンド「{{name}}」を削除しました", "已移除入站「{{name}}」"],
        "audit.nodemgt_inbound_reorder" => ["调整了「{{name}}」的入站顺序", "Reordered inbounds on {{name}}", "「{{name}}」のインバウンドの並びを変更しました", "已調整「{{name}}」的入站順序"],
        "audit.nodemgt_inbound_upsert" => ["保存了入站「{{name}}」", "Saved inbound {{name}}", "インバウンド「{{name}}」を保存しました", "已儲存入站「{{name}}」"],
        "audit.nodemgt_modify" => ["修改了用户额度", "Updated a user's quota", "ユーザーの容量を変更しました", "已修改使用者額度"],
        "audit.nodemgt_node_upsert" => ["将节点「{{name}}」的出站地址族设为「{{stack}}」", "Set the outbound IP stack of {{name}} to {{stack}}", "ノード「{{name}}」の出方向アドレス族を「{{stack}}」に設定しました", "已將節點「{{name}}」的出站位址族設為「{{stack}}」"],
        "audit.nodemgt_outbound_delete" => ["删除了出站「{{name}}」", "Deleted outbound {{name}}", "アウトバウンド「{{name}}」を削除しました", "已移除出站「{{name}}」"],
        "audit.nodemgt_outbound_upsert" => ["保存了出站「{{name}}」", "Saved outbound {{name}}", "アウトバウンド「{{name}}」を保存しました", "已儲存出站「{{name}}」"],
        "audit.nodemgt_plan_apply" => ["将套餐应用到用户", "Applied a plan to a user", "プランをユーザーに適用しました", "已將方案套用到使用者"],
        "audit.nodemgt_plan_delete" => ["删除了套餐「{{name}}」", "Deleted plan {{name}}", "プラン「{{name}}」を削除しました", "已移除方案「{{name}}」"],
        "audit.nodemgt_plan_upsert" => ["保存了套餐「{{name}}」", "Saved plan {{name}}", "プラン「{{name}}」を保存しました", "已儲存方案「{{name}}」"],
        "audit.nodemgt_renew" => ["续费了用户套餐", "Renewed a user's plan", "ユーザーのプランを更新しました", "已為使用者續約方案"],
        "audit.nodemgt_root_cert_auto_renew" => ["更新了根证书「{{name}}」的自动续期", "Updated auto-renewal for root certificate {{name}}", "ルート証明書「{{name}}」の自動更新を変更しました", "已更新根憑證「{{name}}」的自動續期"],
        "audit.nodemgt_root_cert_delete" => ["删除了根证书「{{name}}」", "Deleted root certificate {{name}}", "ルート証明書「{{name}}」を削除しました", "已移除根憑證「{{name}}」"],
        "audit.nodemgt_root_cert_issue" => ["签发了根证书「{{name}}」", "Issued root certificate {{name}}", "ルート証明書「{{name}}」を発行しました", "已簽發根憑證「{{name}}」"],
        "audit.nodemgt_route_delete" => ["删除了路由「{{name}}」", "Deleted route {{name}}", "ルート「{{name}}」を削除しました", "已移除路由「{{name}}」"],
        "audit.nodemgt_route_upsert" => ["保存了路由「{{name}}」", "Saved route {{name}}", "ルート「{{name}}」を保存しました", "已儲存路由「{{name}}」"],
        "audit.nodemgt_settings_set" => ["保存了节点管理设置「{{name}}」", "Saved node management settings: {{name}}", "ノード管理設定「{{name}}」を保存しました", "已儲存節點管理設定「{{name}}」"],
        "audit.nodemgt_subscription_delete" => ["删除了用户「{{name}}」的订阅", "Deleted the subscription for {{name}}", "ユーザー「{{name}}」のサブスクリプションを削除しました", "已移除使用者「{{name}}」的訂閱"],
        "audit.nodemgt_subscription_upsert" => ["保存了用户「{{name}}」的订阅", "Saved the subscription for {{name}}", "ユーザー「{{name}}」のサブスクリプションを保存しました", "已儲存使用者「{{name}}」的訂閱"],
        "audit.nodemgt_template_bind" => ["绑定了订阅模板", "Bound a subscription template", "サブスクリプションテンプレートを割り当てました", "已綁定訂閱範本"],
        "audit.nodemgt_template_delete" => ["删除了订阅模板「{{name}}」", "Deleted subscription template {{name}}", "サブスクリプションテンプレート「{{name}}」を削除しました", "已移除訂閱範本「{{name}}」"],
        "audit.nodemgt_template_upsert" => ["保存了订阅模板「{{name}}」", "Saved subscription template {{name}}", "サブスクリプションテンプレート「{{name}}」を保存しました", "已儲存訂閱範本「{{name}}」"],
        "audit.nodemgt_topup" => ["给用户加量 {{name}} 字节", "Added {{name}} bytes to a user", "ユーザーに {{name}} バイトを追加しました", "已為使用者加量 {{name}} 位元組"],
        "audit.nodemgt_unassign" => ["取消了用户套餐", "Removed a user's plan", "ユーザーのプランを解除しました", "已取消使用者方案"],
        "audit.nodemgt_user_clear_ips" => ["清除了用户「{{name}}」的在线 IP", "Cleared online IPs for {{name}}", "ユーザー「{{name}}」のオンライン IP を消去しました", "已清除使用者「{{name}}」的線上 IP"],
        "audit.nodemgt_user_delete" => ["删除了用户「{{name}}」", "Deleted user {{name}}", "ユーザー「{{name}}」を削除しました", "已移除使用者「{{name}}」"],
        "audit.nodemgt_user_set_status" => ["将用户「{{name}}」设为「{{status}}」", "Set user {{name}} to {{status}}", "ユーザー「{{name}}」を「{{status}}」に設定しました", "已將使用者「{{name}}」設為「{{status}}」"],
        "audit.nodemgt_user_upsert" => ["保存了用户「{{name}}」", "Saved user {{name}}", "ユーザー「{{name}}」を保存しました", "已儲存使用者「{{name}}」"],
        "audit.oauth_init_fail" => ["初始化单点登录失败：{{error}}", "Failed to initialize single sign-on: {{error}}", "シングルサインオンの初期化に失敗しました：{{error}}", "無法初始化 SSO 設定：{{error}}"],
        "audit.oidc_load_fail" => ["加载单点登录提供商失败：{{error}}", "Failed to load the single sign-on provider: {{error}}", "シングルサインオン提供元の読み込みに失敗しました：{{error}}", "無法載入 SSO Provider：{{error}}"],
        "audit.order_clients" => ["调整了服务器顺序", "Reordered servers", "サーバーの並び順を変更しました", "已調整伺服器順序"],
        "audit.passkey_add" => ["添加了通行密钥「{{name}}」", "Added passkey {{name}}", "パスキー「{{name}}」を追加しました", "已建立通行密鑰「{{name}}」"],
        "audit.passkey_remove" => ["移除了一把通行密钥", "Removed a passkey", "パスキーを削除しました", "已移除通行密鑰"],
        "audit.ping_latency_default" => ["更新了延迟异常告警的默认配置", "Updated the default latency alert", "遅延異常警報の既定設定を更新しました", "已更新延遲警報的預設值"],
        "audit.ping_loss_add" => ["添加了服务器「{{name}}」在任务「{{task}}」上的延迟监测告警", "Added a latency alert for {{name}} on task {{task}}", "サーバー「{{name}}」のタスク「{{task}}」に遅延監視警報を追加しました", "已為檢測項目：「{{task}}」中的伺服器「{{name}}」新增掉包警報通知"],
        "audit.ping_loss_add_batch" => ["添加了 {{count}} 条延迟监测告警", "Added {{count}} latency alerts", "遅延監視警報を {{count}} 件追加しました", "已新增 {{count}} 筆掉包警報通知"],
        "audit.ping_loss_default" => ["更新了丢包异常告警的默认配置", "Updated the default packet-loss alert", "パケット損失異常警報の既定設定を更新しました", "已更新掉包警報的預設值"],
        "audit.ping_loss_delete" => ["删除了服务器「{{name}}」在任务「{{task}}」上的延迟监测告警", "Deleted the latency alert for {{name}} on task {{task}}", "サーバー「{{name}}」のタスク「{{task}}」の遅延監視警報を削除しました", "已為檢測項目：「{{task}}」移除伺服器「{{name}}」的掉包警報通知"],
        "audit.ping_loss_delete_batch" => ["删除了 {{count}} 条延迟监测告警", "Deleted {{count}} latency alerts", "遅延監視警報を {{count}} 件削除しました", "已移除 {{count}} 筆掉包警報通知"],
        "audit.ping_loss_edit" => ["修改了服务器「{{name}}」在任务「{{task}}」上的延迟监测告警", "Edited the latency alert for {{name}} on task {{task}}", "サーバー「{{name}}」のタスク「{{task}}」の遅延監視警報を変更しました", "已為檢測項目：「{{task}}」變更伺服器「{{name}}」的掉包警報通知"],
        "audit.ping_loss_edit_batch" => ["修改了 {{count}} 条延迟监测告警", "Edited {{count}} latency alerts", "遅延監視警報を {{count}} 件変更しました", "已變更 {{count}} 筆掉包警報通知設定"],
        "audit.protection_group" => ["保存了服务防护联动组「{{name}}」", "Saved service protection group {{name}}", "サービス防護グループ「{{name}}」を保存しました", "已儲存服務防護連動組「{{name}}」"],
        "audit.protection_group_delete" => ["删除了服务防护联动组「{{name}}」", "Deleted service protection group {{name}}", "サービス防護グループ「{{name}}」を削除しました", "已刪除服務防護連動組「{{name}}」"],
        "audit.protection_save" => ["保存了服务器「{{name}}」的服务防护策略", "Saved service protection policy for {{name}}", "サーバー「{{name}}」のサービス防護ポリシーを保存しました", "已儲存伺服器「{{name}}」的服務防護策略"],
        "audit.protection_unban" => ["解除了服务器「{{name}}」的服务防护封禁", "Unbanned a service protection IP on {{name}}", "サーバー「{{name}}」のサービス防護ブロックを解除しました", "已解除伺服器「{{name}}」的服務防護封鎖"],
        "audit.protection_upgrade" => ["在服务器「{{name}}」上升级并启用了 nftables 防护", "Upgraded and enabled nftables protection on {{name}}", "サーバー「{{name}}」で nftables 防護を有効化しました", "已在伺服器「{{name}}」升級並啟用 nftables 防護"],
        "audit.records_clear" => ["清空了记录", "Cleared records", "記録を消去しました", "已清理記錄"],
        "audit.records_clear_all" => ["清空了记录和延迟监测数据", "Cleared records and latency data", "記録と遅延監視データを消去しました", "已清理記錄與監控數據"],
        "audit.remote_close" => ["断开了服务器「{{name}}」的远程会话，持续 {{duration}}", "Disconnected the remote session for {{name}} after {{duration}}", "サーバー「{{name}}」のリモートセッションを切断しました（{{duration}}）", "已中斷伺服器「{{name}}」的遠端工作階段，持續 {{duration}}"],
        "audit.remote_file" => ["在服务器「{{name}}」上请求了{{operation}}", "Requested to {{operation}} on {{name}}", "サーバー「{{name}}」で{{operation}}を要求しました", "已向伺服器「{{name}}」發起：{{operation}}"],
        "audit.remote_open" => ["建立了服务器「{{name}}」的远程会话", "Opened a remote session for {{name}}", "サーバー「{{name}}」のリモートセッションを開始しました", "已建立伺服器「{{name}}」的遠端工作階段"],
        "audit.remote_request" => ["请求连接服务器「{{name}}」的远程会话", "Requested a remote session for {{name}}", "サーバー「{{name}}」へのリモートセッションを要求しました", "已發起伺服器「{{name}}」的遠端連線請求"],
        "audit.renewal_fail" => ["自动续费服务器「{{name}}」失败：{{error}}", "Failed to auto-renew {{name}}: {{error}}", "サーバー「{{name}}」の自動更新に失敗しました：{{error}}", "無法自動續訂伺服器「{{name}}」，錯誤訊息：{{error}}"],
        "audit.renewal_ok" => ["已自动续费服务器「{{name}}」，到期日 {{until}}", "Auto-renewed {{name}} until {{until}}", "サーバー「{{name}}」を {{until}} まで自動更新しました", "已自動續訂伺服器「{{name}}」，有效期限延展至：{{until}}"],
        "audit.scheduled_exec_delete" => ["删除了定时任务「{{name}}」", "Deleted the scheduled task \"{{name}}\"", "定時タスク「{{name}}」を削除しました", "已移除排程作業「{{name}}」"],
        "audit.scheduled_exec_run" => ["执行了定时任务「{{name}}」，任务 {{id}}", "Ran the scheduled task \"{{name}}\", task {{id}}", "定時タスク「{{name}}」を実行しました。タスク {{id}}", "已執行排程作業「{{name}}」，編號：{{id}}"],
        "audit.scheduled_exec_save" => ["保存了定时任务「{{name}}」", "Saved the scheduled task \"{{name}}\"", "定時タスク「{{name}}」を保存しました", "已更新排程作業「{{name}}」"],
        "audit.scheduled_exec_stop" => ["停用了定时任务「{{name}}」", "Stopped the scheduled task \"{{name}}\"", "定時タスク「{{name}}」を停止しました", "已暫停排程作業「{{name}}」"],
        "audit.secret_clear" => ["清空了「{{setting}}」", "Cleared {{setting}}", "「{{setting}}」を消去しました", "已移除「{{setting}}」"],
        "audit.secret_replace" => ["更换了「{{setting}}」", "Replaced {{setting}}", "「{{setting}}」を差し替えました", "已更換「{{setting}}」"],
        "audit.secret_set" => ["设置了「{{setting}}」", "Set {{setting}}", "「{{setting}}」を設定しました", "已設定「{{setting}}」"],
        "audit.self_update" => ["安排了更新到 {{version}}（{{hash}}）", "Scheduled an update to {{version}} ({{hash}})", "{{version}}（{{hash}}）への更新を予約しました", "已排程更新至 {{version}}（{{hash}}）"],
        "audit.server_fatal" => ["服务遇到严重错误：{{error}}", "The server hit a fatal error: {{error}}", "サーバーで致命的なエラーが発生しました：{{error}}", "Lite 服務出現嚴重錯誤：{{error}}"],
        "audit.server_shutdown" => ["服务正在关闭", "The server is shutting down", "サーバーを停止しています", "Lite 服務正在關閉"],
        "audit.session_delete" => ["删除了一条登录会话", "Deleted a sign-in session", "ログインセッションを削除しました", "已結束該工作階段"],
        "audit.session_delete_all" => ["删除了全部登录会话", "Deleted every sign-in session", "すべてのログインセッションを削除しました", "已結束所有工作階段"],
        "audit.sso_bind" => ["绑定了外部账户", "Linked an external account", "外部アカウントを連携しました", "已連動 SSO 帳號"],
        "audit.sso_passkey" => ["通过单点登录确认了账户，以便使用通行密钥", "Confirmed the account with single sign-on for a passkey", "パスキー利用のためシングルサインオンでアカウントを確認しました", "已透過 SSO 帳號啟用通行密鑰"],
        "audit.terminal_task" => ["下发了远程命令，任务 {{id}}", "Sent a remote command, task {{id}}", "リモートコマンドを送信しました。タスク {{id}}", "已傳送遠端指令，編號：{{id}}"],
        "audit.text_update" => ["更新了「{{setting}}」", "Updated {{setting}}", "「{{setting}}」を更新しました", "已更新「{{setting}}」"],
        "audit.theme_auto_update_fail" => ["主题自动更新失败：{{error}}", "Automatic theme update failed: {{error}}", "テーマの自動更新に失敗しました：{{error}}", "無法完成主題自動更新：{{error}}"],
        "audit.theme_auto_update_interval" => ["将主题自动更新间隔改为 {{hours}} 小时", "Changed the automatic theme update interval to {{hours}} hours", "テーマの自動更新間隔を {{hours}} 時間に変更しました", "已將主題自動更新頻率改為 {{hours}} 小時"],
        "audit.theme_auto_update_off" => ["关闭了主题自动更新", "Turned off automatic theme updates", "テーマの自動更新をオフにしました", "已停用主題自動更新功能"],
        "audit.theme_auto_update_on" => ["开启了主题自动更新，间隔 {{hours}} 小时", "Turned on automatic theme updates every {{hours}} hours", "テーマの自動更新をオンにしました。間隔は {{hours}} 時間です", "已啟用主題自動更新功能，每隔 {{hours}} 小時將自動執行"],
        "audit.theme_auto_update_run" => ["主题自动更新完成：更新 {{updated}} 个，已是最新 {{current}} 个，跳过 {{skipped}} 个，失败 {{failed}} 个", "Automatic theme update finished: {{updated}} updated, {{current}} already current, {{skipped}} skipped, {{failed}} failed", "テーマの自動更新が完了しました。更新 {{updated}} 件、最新 {{current}} 件、スキップ {{skipped}} 件、失敗 {{failed}} 件", "已執行主題自動更新：更新 {{updated}} 個，已是最新 {{current}} 個，略過 {{skipped}} 個，出錯 {{failed}} 個"],
        "audit.theme_update_all" => ["执行了主题一键更新：更新 {{updated}} 个，已是最新 {{current}} 个，跳过 {{skipped}} 个，失败 {{failed}} 个", "Ran a one-click theme update: {{updated}} updated, {{current}} already current, {{skipped}} skipped, {{failed}} failed", "テーマの一括更新を実行しました。更新 {{updated}} 件、最新 {{current}} 件、スキップ {{skipped}} 件、失敗 {{failed}} 件", "已執行主題一鍵更新：更新 {{updated}} 個，已是最新 {{current}} 個，略過 {{skipped}} 個，出錯 {{failed}} 個"],
        "audit.theme_update_all_fail" => ["执行主题一键更新失败：{{error}}", "One-click theme update failed: {{error}}", "テーマの一括更新に失敗しました：{{error}}", "無法執行主題一鍵更新：{{error}}"],
        "audit.traffic_calibrate" => ["校准了服务器「{{name}}」的本周期流量，上行 {{up}}，下行 {{down}}", "Calibrated this cycle's traffic for {{name}}: up {{up}}, down {{down}}", "サーバー「{{name}}」の今周期トラフィックを校正しました。上り {{up}}、下り {{down}}", "已校正伺服器「{{name}}」本期傳輸用量，上傳：{{up}}，下載：{{down}}"],
        "audit.user_update" => ["更新了账户资料", "Updated the account profile", "アカウント情報を更新しました", "已更新帳號資訊"],
        "audit.value_change" => ["将「{{setting}}」从「{{from}}」改为「{{to}}」", "Changed {{setting}} from {{from}} to {{to}}", "「{{setting}}」を「{{from}}」から「{{to}}」に変更しました", "已將「{{setting}}」從「{{from}}」變更為「{{to}}」"],
        "audit.visitor" => ["访客事件 {{detail}}", "Visitor event {{detail}}", "訪問者イベント {{detail}}", "訪客記錄 {{detail}}"],
        "audit.xterm_update" => ["更新了终端设置", "Updated terminal settings", "ターミナル設定を更新しました", "已更新終端機設定"],
        _ => return None,
    })
}
