use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use futures_util::future::join_all;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::database::return_route::{
    ReturnRouteStatus, MAINLAND_OUTCOME_INDETERMINATE, MAINLAND_OUTCOME_INVALID,
    MAINLAND_OUTCOME_REACHABLE, MAINLAND_OUTCOME_TRUNCATED, RETURN_ROUTE_LINE_CN2_PENDING,
    RETURN_ROUTE_LINE_CUG_OPTIMIZED, RETURN_ROUTE_LINE_CUG_PENDING, RETURN_ROUTE_LINE_CUG_VIP,
};
use crate::protocol::v2;
use crate::utils::log;

pub const RETURN_ROUTE_RULE_SCHEMA_VERSION: i32 = 1;
pub const RETURN_ROUTE_RULE_EXTERNAL_PATH: &str = "./data/return-route-signatures.json";
pub const RETURN_ROUTE_BGP_EXTERNAL_PATH: &str = "./data/return-route-bgp-prefixes.json";
pub const RETURN_ROUTE_BGP_DEFAULT_URL: &str =
    "https://raw.githubusercontent.com/nuomiiiii/Lite/main/database/tasks/return_route_bgp_prefixes.json";
pub const RETURN_ROUTE_RULE_POLL_INTERVAL: Duration = Duration::from_secs(2);
pub const RETURN_ROUTE_BGP_REFRESH_INTERVAL: Duration = Duration::from_secs(2 * 3600);
pub const RETURN_ROUTE_RULE_MAX_SIZE: usize = 2 << 20;
pub const RETURN_ROUTE_BGP_RULE_MAX_SIZE: usize = 16 << 20;
pub const RETURN_ROUTE_BGP_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30);
pub const RETURN_ROUTE_ASN_LOOKUP_TIMEOUT: Duration = Duration::from_secs(6);
pub const RETURN_ROUTE_ASN_PROVIDER_TIMEOUT: Duration = Duration::from_millis(1500);
pub const RETURN_ROUTE_BGP_RULE_URL_ENV: &str = "LITE_RETURN_ROUTE_BGP_RULE_URL";

pub fn bgp_source_url() -> String {
    if let Ok(val) = std::env::var(RETURN_ROUTE_BGP_RULE_URL_ENV) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    RETURN_ROUTE_BGP_DEFAULT_URL.to_string()
}

pub const MAINLAND_LINE_STATE_STABLE: &str = "stable";
pub const MAINLAND_LINE_STATE_SWITCHING: &str = "switching";
pub const MAINLAND_LINE_STATE_REBASING: &str = "rebasing";

const MAINLAND_MIN_TRUNCATION_TIMEOUTS: i32 = 3;
const MAINLAND_ANCHOR_WINDOW: usize = 3;
const MAINLAND_ANCHOR_HITS: usize = 2;
const MAINLAND_RECENT_PATH_LIMIT: usize = 5;

const ASN_CACHE_MAX_ENTRIES: usize = 8192;
const ASN_CACHE_SWEEP_EVERY: u64 = 256;

const BUILTIN_RULE_JSON: &[u8] = include_bytes!("../../../assets/return_route_signatures.json");

pub const REQUIRED_ASN_GROUPS: &[&str] = &[
    "cmin2",
    "cmi",
    "cn2_global",
    "cn2_backbone",
    "telecom_163",
    "unicom_10099",
    "unicom_9929",
    "unicom_4837",
    "cmnet",
];

pub const REQUIRED_CONFIDENCE_KEYS: &[&str] = &[
    "cmin2",
    "cmi",
    "cn2_gia",
    "cn2_gt_strong",
    "cn2_gt",
    "cn2_gt_prefix_only",
    "unicom_10099",
    "unicom_9929",
    "unicom_4837",
    "telecom_163",
    "telecom_163_prefix",
    "cmnet",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReturnRouteRuleDocument {
    pub schema_version: i32,
    pub rule_version: String,
    pub asn_groups: BTreeMap<String, Vec<i32>>,
    pub prefix_groups: BTreeMap<String, Vec<String>>,
    pub confidence: BTreeMap<String, f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReturnRouteBGPRuleDocument {
    pub schema_version: i32,
    pub generated_at: DateTime<Utc>,
    #[serde(default)]
    pub source: String,
    pub prefix_groups: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReturnRouteRuleStatus {
    pub source: String,
    pub rule_version: String,
    pub schema_version: i32,
    pub loaded_at: DateTime<Utc>,
    pub last_attempt_at: DateTime<Utc>,
    pub external_path: String,
    pub asn_rule_count: usize,
    pub manual_cidr_count: usize,
    pub bgp_cidr_count: usize,
    pub cidr_rule_count: usize,
    pub last_error: String,
    pub watching: bool,
    pub bgp_source_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bgp_generated_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bgp_loaded_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bgp_next_refresh_at: Option<DateTime<Utc>>,
    pub bgp_last_error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReturnRouteRuleView {
    pub status: ReturnRouteRuleStatus,
    pub rules: ReturnRouteRuleDocument,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpPrefix {
    V4 { net: u32, mask: u32, bits: u8 },
    V6 { net: u128, mask: u128, bits: u8 },
}

impl IpPrefix {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        let Some((ip_part, len_part)) = s.split_once('/') else {
            return Err(format!("invalid CIDR {raw:?}"));
        };
        let ip: IpAddr = ip_part
            .trim()
            .parse()
            .map_err(|_| format!("invalid CIDR IP {raw:?}"))?;
        let bits: u8 = len_part
            .trim()
            .parse()
            .map_err(|_| format!("invalid CIDR prefix length {raw:?}"))?;
        match ip {
            IpAddr::V4(v4) => {
                if bits > 32 {
                    return Err(format!("invalid IPv4 CIDR {raw:?}"));
                }
                let mask = if bits == 0 {
                    0
                } else {
                    !0u32 << (32 - bits)
                };
                let net = u32::from(v4) & mask;
                Ok(IpPrefix::V4 { net, mask, bits })
            }
            IpAddr::V6(v6) => {
                if bits > 128 {
                    return Err(format!("invalid IPv6 CIDR {raw:?}"));
                }
                let mask = if bits == 0 {
                    0
                } else {
                    !0u128 << (128 - bits)
                };
                let net = u128::from(v6) & mask;
                Ok(IpPrefix::V6 { net, mask, bits })
            }
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (IpPrefix::V4 { net, mask, .. }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == net,
            (IpPrefix::V6 { net, mask, .. }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == net,
            _ => false,
        }
    }

    pub fn mask_bits(&self) -> u8 {
        match *self {
            IpPrefix::V4 { bits, .. } | IpPrefix::V6 { bits, .. } => bits,
        }
    }

    pub fn first_octet(&self) -> Option<usize> {
        match *self {
            IpPrefix::V4 { net, bits, .. } if bits >= 8 => Some(((net >> 24) & 0xff) as usize),
            IpPrefix::V6 { net, bits, .. } if bits >= 8 => Some(((net >> 120) & 0xff) as usize),
            _ => None,
        }
    }

    pub fn is_v4(&self) -> bool {
        matches!(self, IpPrefix::V4 { .. })
    }

    pub fn canonical_string(&self) -> String {
        match *self {
            IpPrefix::V4 { net, bits, .. } => format!("{}/{bits}", Ipv4Addr::from(net)),
            IpPrefix::V6 { net, bits, .. } => format!("{}/{bits}", Ipv6Addr::from(net)),
        }
    }
}

#[derive(Debug, Clone)]
struct PrefixRule {
    group: String,
    prefix: IpPrefix,
}

#[derive(Debug, Clone)]
pub struct CompiledReturnRouteRules {
    pub document: ReturnRouteRuleDocument,
    asn_groups: HashMap<String, HashSet<i32>>,
    v4_buckets: Vec<Vec<PrefixRule>>,
    v4_fallback: Vec<PrefixRule>,
    v6_buckets: Vec<Vec<PrefixRule>>,
    v6_fallback: Vec<PrefixRule>,
    pub asn_rule_count: usize,
    pub cidr_rule_count: usize,
}

#[derive(Debug, Clone)]
struct CompiledBgpRules {
    document: ReturnRouteBGPRuleDocument,
    prefix_groups: HashMap<String, Vec<IpPrefix>>,
}

impl CompiledReturnRouteRules {
    pub fn has_asn(&self, group: &str, asn: i32) -> bool {
        if asn <= 0 {
            return false;
        }
        self.asn_groups
            .get(group)
            .map(|s| s.contains(&asn))
            .unwrap_or(false)
    }

    pub fn has_prefix(&self, group: &str, ip_str: &str) -> bool {
        if group.is_empty() {
            return false;
        }
        let Ok(ip) = ip_str.trim().parse::<IpAddr>() else {
            return false;
        };
        self.match_prefix_group(ip).as_deref() == Some(group)
    }

    pub fn has_signature(&self, group: &str, hop: &ReturnRouteSignature) -> bool {
        self.has_asn(group, hop.asn) || self.has_prefix(group, &hop.ip)
    }

    pub fn match_prefix_group(&self, ip: IpAddr) -> Option<String> {
        let (bucket, fallback) = match ip {
            IpAddr::V4(v4) => {
                let idx = v4.octets()[0] as usize;
                (&self.v4_buckets[idx], &self.v4_fallback)
            }
            IpAddr::V6(v6) => {
                let idx = v6.octets()[0] as usize;
                (&self.v6_buckets[idx], &self.v6_fallback)
            }
        };
        let mut best_group: Option<&str> = None;
        let mut best_bits: i32 = -1;
        for rule in bucket.iter().chain(fallback.iter()) {
            if rule.prefix.contains(ip) && (rule.prefix.mask_bits() as i32) > best_bits {
                best_bits = rule.prefix.mask_bits() as i32;
                best_group = Some(rule.group.as_str());
            }
        }
        best_group.map(ToString::to_string)
    }

    pub fn local_asn_for_ip(&self, ip: IpAddr) -> i32 {
        let Some(group) = self.match_prefix_group(ip) else {
            return 0;
        };
        self.document
            .asn_groups
            .get(&group)
            .and_then(|list| list.first().copied())
            .unwrap_or(0)
    }

    pub fn confidence(&self, key: &str) -> f64 {
        self.document.confidence.get(key).copied().unwrap_or(0.0)
    }
}

fn validate_rule_keys<T>(
    name: &str,
    values: &BTreeMap<String, T>,
    required: &[&str],
) -> Result<(), String> {
    for &key in required {
        if !values.contains_key(key) {
            return Err(format!("{name} 缺少必需分组 {key:?}"));
        }
    }
    for key in values.keys() {
        if !required.contains(&key.as_str()) {
            return Err(format!("{name} 包含未知分组 {key:?}"));
        }
    }
    Ok(())
}

fn deserialize_single_json<T: serde::de::DeserializeOwned>(
    data: &[u8],
    err_prefix: &str,
) -> Result<T, String> {
    let mut de = serde_json::Deserializer::from_slice(data);
    let doc = T::deserialize(&mut de).map_err(|e| format!("{err_prefix}: {e}"))?;
    de.end()
        .map_err(|_| "规则文件只能包含一个 JSON 对象".to_string())?;
    Ok(doc)
}

fn build_compiled(
    mut doc: ReturnRouteRuleDocument,
    extra_prefixes: Option<&HashMap<String, Vec<IpPrefix>>>,
) -> Result<CompiledReturnRouteRules, String> {
    if doc.schema_version != RETURN_ROUTE_RULE_SCHEMA_VERSION {
        return Err(format!(
            "不支持的 schema_version {}，当前仅支持 {}",
            doc.schema_version, RETURN_ROUTE_RULE_SCHEMA_VERSION
        ));
    }
    doc.rule_version = doc.rule_version.trim().to_string();
    if doc.rule_version.is_empty() {
        return Err("rule_version 不能为空".to_string());
    }
    validate_rule_keys("asn_groups", &doc.asn_groups, REQUIRED_ASN_GROUPS)?;
    validate_rule_keys("prefix_groups", &doc.prefix_groups, REQUIRED_ASN_GROUPS)?;
    validate_rule_keys("confidence", &doc.confidence, REQUIRED_CONFIDENCE_KEYS)?;

    let mut asn_groups: HashMap<String, HashSet<i32>> = HashMap::new();
    let mut seen_asns: HashMap<i32, &str> = HashMap::new();
    let mut asn_rule_count = 0usize;
    for &group in REQUIRED_ASN_GROUPS {
        let asns = &doc.asn_groups[group];
        let mut set = HashSet::new();
        for &asn in asns {
            if asn <= 0 {
                return Err(format!("asn_groups.{group} 包含无效 ASN {asn}"));
            }
            if let Some(prev) = seen_asns.insert(asn, group) {
                return Err(format!("ASN {asn} 同时出现在 {prev} 和 {group}"));
            }
            set.insert(asn);
            asn_rule_count += 1;
        }
        asn_groups.insert(group.to_string(), set);
    }
    for &key in REQUIRED_CONFIDENCE_KEYS {
        let val = doc.confidence[key];
        if !val.is_finite() || val <= 0.0 || val > 1.0 {
            return Err(format!("confidence.{key} 必须大于 0 且不超过 1"));
        }
    }

    let mut v4_buckets: Vec<Vec<PrefixRule>> = vec![Vec::new(); 256];
    let mut v4_fallback: Vec<PrefixRule> = Vec::new();
    let mut v6_buckets: Vec<Vec<PrefixRule>> = vec![Vec::new(); 256];
    let mut v6_fallback: Vec<PrefixRule> = Vec::new();
    let mut cidr_rule_count = 0usize;

    let mut add_prefix = |group: &str, prefix: IpPrefix| {
        let rule = PrefixRule {
            group: group.to_string(),
            prefix,
        };
        if prefix.is_v4() {
            if let Some(oct) = prefix.first_octet() {
                v4_buckets[oct].push(rule);
            } else {
                v4_fallback.push(rule);
            }
        } else if let Some(oct) = prefix.first_octet() {
            v6_buckets[oct].push(rule);
        } else {
            v6_fallback.push(rule);
        }
        cidr_rule_count += 1;
    };

    let mut seen_prefixes: HashMap<IpPrefix, &str> = HashMap::new();
    for &group in REQUIRED_ASN_GROUPS {
        for raw in &doc.prefix_groups[group] {
            let parsed = IpPrefix::parse(raw)
                .map_err(|_| format!("prefix_groups.{group} 包含无效网段 {raw:?}"))?;
            if let Some(prev) = seen_prefixes.insert(parsed, group) {
                return Err(format!(
                    "网段 {} 同时出现在 {prev} 和 {group}",
                    parsed.canonical_string()
                ));
            }
            add_prefix(group, parsed);
        }
    }
    // Manual prefixes take precedence over BGP prefixes with the exact same CIDR.
    if let Some(extra) = extra_prefixes {
        for &group in REQUIRED_ASN_GROUPS {
            if let Some(list) = extra.get(group) {
                for &p in list {
                    if seen_prefixes.contains_key(&p) {
                        continue;
                    }
                    seen_prefixes.insert(p, group);
                    add_prefix(group, p);
                }
            }
        }
    }

    Ok(CompiledReturnRouteRules {
        document: doc,
        asn_groups,
        v4_buckets,
        v4_fallback,
        v6_buckets,
        v6_fallback,
        asn_rule_count,
        cidr_rule_count,
    })
}

pub fn compile_return_route_rules(data: &[u8]) -> Result<CompiledReturnRouteRules, String> {
    let doc: ReturnRouteRuleDocument = deserialize_single_json(data, "解析规则文件失败")?;
    build_compiled(doc, None)
}

fn compile_bgp_rules(data: &[u8]) -> Result<CompiledBgpRules, String> {
    let mut doc: ReturnRouteBGPRuleDocument =
        deserialize_single_json(data, "解析 BGP 规则文件失败")?;
    if doc.schema_version != RETURN_ROUTE_RULE_SCHEMA_VERSION {
        return Err(format!("不支持的 BGP schema_version {}", doc.schema_version));
    }
    if doc.generated_at.timestamp() == 0 && doc.generated_at.timestamp_subsec_nanos() == 0 {
        return Err("BGP 规则 generated_at 不能为空".to_string());
    }
    doc.source = doc.source.trim().to_string();
    if doc.source.is_empty() {
        return Err("BGP 规则 source 不能为空".to_string());
    }
    validate_rule_keys("prefix_groups", &doc.prefix_groups, REQUIRED_ASN_GROUPS)?;

    let mut prefix_groups: HashMap<String, Vec<IpPrefix>> = HashMap::new();
    let mut normalized_doc_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut seen: HashMap<IpPrefix, &str> = HashMap::new();
    for &group in REQUIRED_ASN_GROUPS {
        let mut parsed_list = Vec::new();
        let mut norm_list = Vec::new();
        for raw in &doc.prefix_groups[group] {
            let parsed = IpPrefix::parse(raw)
                .map_err(|_| format!("prefix_groups.{group} 包含无效网段 {raw:?}"))?;
            let canonical = parsed.canonical_string();
            if let Some(prev) = seen.insert(parsed, group) {
                return Err(format!("BGP 网段 {canonical} 同时出现在 {prev} 和 {group}"));
            }
            parsed_list.push(parsed);
            norm_list.push(canonical);
        }
        prefix_groups.insert(group.to_string(), parsed_list);
        normalized_doc_groups.insert(group.to_string(), norm_list);
    }
    doc.prefix_groups = normalized_doc_groups;
    Ok(CompiledBgpRules {
        document: doc,
        prefix_groups,
    })
}

struct RuleStateInner {
    builtin: Arc<CompiledReturnRouteRules>,
    base: Arc<CompiledReturnRouteRules>,
    bgp: Option<CompiledBgpRules>,
    active: Arc<CompiledReturnRouteRules>,
    status: ReturnRouteRuleStatus,
    external_path: PathBuf,
    bgp_path: PathBuf,
    watched_digest: String,
    watcher_handle: Option<tokio::task::JoinHandle<()>>,
}

struct AsnCacheEntry {
    asn: i32,
    expires: Instant,
}

pub struct ReturnRouteRuleManager {
    inner: RwLock<RuleStateInner>,
    asn_cache: Mutex<(HashMap<String, AsnCacheEntry>, u64)>,
    http: reqwest::Client,
}

impl ReturnRouteRuleManager {
    pub fn new(external_path: Option<PathBuf>, bgp_path: Option<PathBuf>) -> Self {
        let builtin = Arc::new(
            compile_return_route_rules(BUILTIN_RULE_JSON)
                .expect("invalid embedded return_route_signatures.json"),
        );
        let now = Utc::now();
        let ext = external_path.unwrap_or_else(|| PathBuf::from(RETURN_ROUTE_RULE_EXTERNAL_PATH));
        let bgp = bgp_path.unwrap_or_else(|| PathBuf::from(RETURN_ROUTE_BGP_EXTERNAL_PATH));
        let status = ReturnRouteRuleStatus {
            source: "builtin".to_string(),
            rule_version: builtin.document.rule_version.clone(),
            schema_version: builtin.document.schema_version,
            loaded_at: now,
            last_attempt_at: now,
            external_path: ext.to_string_lossy().to_string(),
            asn_rule_count: builtin.asn_rule_count,
            manual_cidr_count: builtin.cidr_rule_count,
            bgp_cidr_count: 0,
            cidr_rule_count: builtin.cidr_rule_count,
            last_error: String::new(),
            watching: false,
            bgp_source_url: bgp_source_url(),
            bgp_generated_at: None,
            bgp_loaded_at: None,
            bgp_next_refresh_at: None,
            bgp_last_error: String::new(),
        };
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .user_agent("Lite-Plus-Return-Route (+https://github.com/nuomiiiii/Lite-Plus)")
            .build()
            .unwrap_or_default();

        Self {
            inner: RwLock::new(RuleStateInner {
                active: Arc::clone(&builtin),
                base: Arc::clone(&builtin),
                builtin,
                bgp: None,
                status,
                external_path: ext,
                bgp_path: bgp,
                watched_digest: String::new(),
                watcher_handle: None,
            }),
            asn_cache: Mutex::new((HashMap::new(), 0)),
            http,
        }
    }

    pub fn current(&self) -> Arc<CompiledReturnRouteRules> {
        Arc::clone(&self.inner.read().unwrap().active)
    }

    pub fn get_view(&self) -> ReturnRouteRuleView {
        let g = self.inner.read().unwrap();
        ReturnRouteRuleView {
            status: g.status.clone(),
            rules: g.base.document.clone(),
        }
    }

    fn rebuild_active_locked(g: &mut RuleStateInner) {
        let bgp_map = g.bgp.as_ref().map(|b| &b.prefix_groups);
        let merged = build_compiled(g.base.document.clone(), bgp_map)
            .map(Arc::new)
            .unwrap_or_else(|_| Arc::clone(&g.base));
        g.status.asn_rule_count = g.base.asn_rule_count;
        g.status.manual_cidr_count = g.base.cidr_rule_count;
        g.status.bgp_cidr_count = merged.cidr_rule_count.saturating_sub(g.base.cidr_rule_count);
        g.status.cidr_rule_count = merged.cidr_rule_count;
        g.status.rule_version = g.base.document.rule_version.clone();
        g.status.schema_version = g.base.document.schema_version;
        g.active = merged;
    }

    pub fn reload_rules(&self) -> Result<ReturnRouteRuleView, String> {
        let now = Utc::now();
        let path = self.inner.read().unwrap().external_path.clone();
        match std::fs::read(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut g = self.inner.write().unwrap();
                g.base = Arc::clone(&g.builtin);
                g.status.source = "builtin".to_string();
                g.status.loaded_at = now;
                g.status.last_attempt_at = now;
                g.status.last_error.clear();
                Self::rebuild_active_locked(&mut g);
                Ok(ReturnRouteRuleView {
                    status: g.status.clone(),
                    rules: g.base.document.clone(),
                })
            }
            Err(e) => {
                let msg = e.to_string();
                let mut g = self.inner.write().unwrap();
                g.status.last_attempt_at = now;
                g.status.last_error = msg.clone();
                Err(msg)
            }
            Ok(data) => {
                if data.len() > RETURN_ROUTE_RULE_MAX_SIZE {
                    let msg = format!("规则文件不能超过 {} MiB", RETURN_ROUTE_RULE_MAX_SIZE >> 20);
                    let mut g = self.inner.write().unwrap();
                    g.status.last_attempt_at = now;
                    g.status.last_error = msg.clone();
                    return Err(msg);
                }
                match compile_return_route_rules(&data) {
                    Ok(compiled) => {
                        let mut g = self.inner.write().unwrap();
                        g.base = Arc::new(compiled);
                        g.status.source = "external".to_string();
                        g.status.loaded_at = now;
                        g.status.last_attempt_at = now;
                        g.status.last_error.clear();
                        Self::rebuild_active_locked(&mut g);
                        Ok(ReturnRouteRuleView {
                            status: g.status.clone(),
                            rules: g.base.document.clone(),
                        })
                    }
                    Err(e) => {
                        let mut g = self.inner.write().unwrap();
                        g.status.last_attempt_at = now;
                        g.status.last_error = e.clone();
                        Err(e)
                    }
                }
            }
        }
    }

    pub fn update_rules(&self, data: &[u8]) -> Result<ReturnRouteRuleView, String> {
        if data.is_empty() {
            return Err("规则文件不能为空".to_string());
        }
        if data.len() > RETURN_ROUTE_RULE_MAX_SIZE {
            return Err(format!(
                "规则文件不能超过 {} MiB",
                RETURN_ROUTE_RULE_MAX_SIZE >> 20
            ));
        }
        let compiled = compile_return_route_rules(data)?;
        let mut formatted = serde_json::to_vec_pretty(&compiled.document)
            .map_err(|e| format!("序列化规则文件失败: {e}"))?;
        formatted.push(b'\n');

        let path = self.inner.read().unwrap().external_path.clone();
        write_file_atomically(&path, &formatted)?;

        let now = Utc::now();
        let mut g = self.inner.write().unwrap();
        g.base = Arc::new(compiled);
        g.status.source = "external".to_string();
        g.status.loaded_at = now;
        g.status.last_attempt_at = now;
        g.status.last_error.clear();
        Self::rebuild_active_locked(&mut g);
        Ok(ReturnRouteRuleView {
            status: g.status.clone(),
            rules: g.base.document.clone(),
        })
    }

    pub fn reload_cached_bgp_rules(&self) -> Result<(), String> {
        let path = self.inner.read().unwrap().bgp_path.clone();
        let data = match std::fs::read(&path) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.to_string()),
        };
        if data.len() > RETURN_ROUTE_BGP_RULE_MAX_SIZE {
            return Err("BGP 缓存文件过大".to_string());
        }
        let compiled = compile_bgp_rules(&data)?;
        let now = Utc::now();
        let mut g = self.inner.write().unwrap();
        g.status.bgp_generated_at = Some(compiled.document.generated_at);
        g.status.bgp_loaded_at = Some(now);
        g.status.bgp_last_error.clear();
        g.bgp = Some(compiled);
        Self::rebuild_active_locked(&mut g);
        Ok(())
    }

    pub async fn refresh_bgp_rules(&self) -> Result<ReturnRouteRuleView, String> {
        let url = bgp_source_url();
        let bgp_path = {
            let mut g = self.inner.write().unwrap();
            g.status.bgp_source_url = url.clone();
            g.bgp_path.clone()
        };
        let client = reqwest::Client::builder()
            .timeout(RETURN_ROUTE_BGP_DOWNLOAD_TIMEOUT)
            .user_agent("Lite-Plus-Return-Route (+https://github.com/nuomiiiii/Lite-Plus)")
            .build()
            .map_err(|e| e.to_string())?;
        let resp = client.get(&url).send().await.map_err(|e| {
            let msg = format!("下载 BGP 网段文件失败: {e}");
            self.inner.write().unwrap().status.bgp_last_error = msg.clone();
            msg
        })?;
        if !resp.status().is_success() {
            let msg = format!("BGP 规则源返回 HTTP {}", resp.status().as_u16());
            self.inner.write().unwrap().status.bgp_last_error = msg.clone();
            return Err(msg);
        }
        let max_err = format!("BGP 规则文件不能超过 {} MiB", RETURN_ROUTE_BGP_RULE_MAX_SIZE >> 20);
        let bytes = read_response_capped(resp, RETURN_ROUTE_BGP_RULE_MAX_SIZE, &max_err)
            .await
            .map_err(|e| {
                self.inner.write().unwrap().status.bgp_last_error = e.clone();
                e
            })?;
        let compiled = compile_bgp_rules(&bytes).map_err(|e| {
            self.inner.write().unwrap().status.bgp_last_error = e.clone();
            e
        })?;
        let mut formatted = serde_json::to_vec_pretty(&compiled.document).map_err(|e| {
            let msg = format!("序列化 BGP 规则文件失败: {e}");
            self.inner.write().unwrap().status.bgp_last_error = msg.clone();
            msg
        })?;
        formatted.push(b'\n');
        write_file_atomically(&bgp_path, &formatted).map_err(|e| {
            self.inner.write().unwrap().status.bgp_last_error = e.clone();
            e
        })?;
        let now = Utc::now();
        let mut g = self.inner.write().unwrap();
        g.status.bgp_generated_at = Some(compiled.document.generated_at);
        g.status.bgp_loaded_at = Some(now);
        g.status.bgp_last_error.clear();
        g.bgp = Some(compiled);
        Self::rebuild_active_locked(&mut g);
        g.watched_digest = files_digest(&g.external_path, &g.bgp_path);
        Ok(ReturnRouteRuleView {
            status: g.status.clone(),
            rules: g.base.document.clone(),
        })
    }

    pub fn start_watcher(self: &Arc<Self>) {
        if let Err(e) = self.reload_rules() {
            log::error(
                "return-route",
                &format!("回程线路人工规则加载失败，继续使用上一版有效规则: {e}"),
            );
        }
        if let Err(e) = self.reload_cached_bgp_rules() {
            log::error(
                "return-route",
                &format!("回程线路 BGP 网段缓存加载失败，继续使用上一版有效规则: {e}"),
            );
        }
        let mut g = self.inner.write().unwrap();
        if g.watcher_handle.is_some() {
            return;
        }
        g.status.bgp_source_url = bgp_source_url();
        g.watched_digest = files_digest(&g.external_path, &g.bgp_path);
        g.status.watching = true;
        let mgr = Arc::clone(self);
        let handle = tokio::spawn(async move {
            let mut file_ticker = tokio::time::interval(RETURN_ROUTE_RULE_POLL_INTERVAL);
            file_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Match Go watchReturnRouteRules: fire BGP refresh on startup, then every 2h.
            let bgp_sleep = tokio::time::sleep(Duration::ZERO);
            tokio::pin!(bgp_sleep);
            loop {
                tokio::select! {
                    _ = file_ticker.tick() => {
                        let (ext, bgp, prev) = {
                            let g = mgr.inner.read().unwrap();
                            (
                                g.external_path.clone(),
                                g.bgp_path.clone(),
                                g.watched_digest.clone(),
                            )
                        };
                        let cur = files_digest(&ext, &bgp);
                        if cur != prev {
                            mgr.inner.write().unwrap().watched_digest = cur;
                            let _ = mgr.reload_rules();
                            let _ = mgr.reload_cached_bgp_rules();
                        }
                    }
                    _ = &mut bgp_sleep => {
                        if let Err(e) = mgr.refresh_bgp_rules().await {
                            log::error(
                                "return-route",
                                &format!("回程线路 BGP 网段更新失败，继续使用上一版有效规则: {e}"),
                            );
                        }
                        let next = Utc::now()
                            + chrono::Duration::seconds(
                                RETURN_ROUTE_BGP_REFRESH_INTERVAL.as_secs() as i64,
                            );
                        mgr.inner.write().unwrap().status.bgp_next_refresh_at = Some(next);
                        bgp_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + RETURN_ROUTE_BGP_REFRESH_INTERVAL);
                    }
                }
            }
        });
        g.watcher_handle = Some(handle);
    }

    pub fn stop_watcher(&self) {
        let mut g = self.inner.write().unwrap();
        if let Some(h) = g.watcher_handle.take() {
            h.abort();
        }
        g.status.watching = false;
    }

    pub async fn lookup_asns(
        &self,
        ips: &[String],
        rules: &CompiledReturnRouteRules,
    ) -> HashMap<String, i32> {
        let unique: Vec<String> = ips
            .iter()
            .cloned()
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        let deadline = Instant::now() + RETURN_ROUTE_ASN_LOOKUP_TIMEOUT;
        let futs = unique.into_iter().map(|ip_str| async move {
            let asn = self.lookup_asn_until(&ip_str, rules, deadline).await;
            (ip_str, asn)
        });
        join_all(futs).await.into_iter().collect()
    }

    pub async fn lookup_asn(&self, value: &str, rules: &CompiledReturnRouteRules) -> i32 {
        self.lookup_asn_until(value, rules, Instant::now() + RETURN_ROUTE_ASN_LOOKUP_TIMEOUT)
            .await
    }

    async fn lookup_asn_until(
        &self,
        value: &str,
        rules: &CompiledReturnRouteRules,
        deadline: Instant,
    ) -> i32 {
        let Ok(ip) = value.trim().parse::<IpAddr>() else {
            return 0;
        };
        if !is_public_ip(ip) {
            return 0;
        }
        let local = rules.local_asn_for_ip(ip);
        if local > 0 {
            return local;
        }
        let key = ip.to_string();
        {
            let guard = self.asn_cache.lock().unwrap();
            if let Some(entry) = guard.0.get(&key) {
                if entry.expires > Instant::now() {
                    return entry.asn;
                }
            }
        }
        let mut asn = 0;
        if let Some(rem) = remaining_provider_budget(deadline) {
            if let Some(a) = lookup_asn_cymru(ip, rem).await {
                asn = a;
            }
        }
        if asn <= 0 {
            if let Some(rem) = remaining_provider_budget(deadline) {
                if let Some(a) = self.lookup_asn_ripestat(ip, rem).await {
                    asn = a;
                }
            }
        }
        if asn <= 0 {
            if let Some(rem) = remaining_provider_budget(deadline) {
                if let Some(a) = self.lookup_asn_bgpview(ip, rem).await {
                    asn = a;
                }
            }
        }
        let ttl = if asn > 0 {
            Duration::from_secs(24 * 3600)
        } else {
            Duration::from_secs(5 * 60)
        };
        self.store_asn_cache(key, asn, Instant::now() + ttl);
        asn
    }

    fn store_asn_cache(&self, key: String, asn: i32, expires: Instant) {
        let now = Instant::now();
        let mut g = self.asn_cache.lock().unwrap();
        g.1 = g.1.wrapping_add(1);
        if g.1 % ASN_CACHE_SWEEP_EVERY == 0 || g.0.len() >= ASN_CACHE_MAX_ENTRIES {
            g.0.retain(|_, v| v.expires > now);
        }
        if !g.0.contains_key(&key) && g.0.len() >= ASN_CACHE_MAX_ENTRIES {
            let to_evict = (g.0.len() - ASN_CACHE_MAX_ENTRIES + 64).min(g.0.len());
            let mut entries: Vec<(String, Instant)> =
                g.0.iter().map(|(k, v)| (k.clone(), v.expires)).collect();
            entries.sort_by_key(|(_, exp)| *exp);
            for (k, _) in entries.into_iter().take(to_evict) {
                g.0.remove(&k);
            }
        }
        g.0.insert(key, AsnCacheEntry { asn, expires });
    }

    async fn lookup_asn_ripestat(&self, ip: IpAddr, timeout: Duration) -> Option<i32> {
        let url = format!(
            "https://stat.ripe.net/data/network-info/data.json?resource={}",
            url::form_urlencoded::byte_serialize(ip.to_string().as_bytes()).collect::<String>()
        );
        let body: serde_json::Value = tokio::time::timeout(timeout, async {
            let resp = self.http.get(&url).send().await.ok()?;
            if !resp.status().is_success() {
                return None;
            }
            resp.json().await.ok()
        })
        .await
        .ok()??;
        let asns = body.get("data")?.get("asns")?.as_array()?;
        for item in asns {
            let asn = parse_asn_json_value(item);
            if asn > 0 {
                return Some(asn);
            }
        }
        None
    }

    async fn lookup_asn_bgpview(&self, ip: IpAddr, timeout: Duration) -> Option<i32> {
        let url = format!("https://api.bgpview.io/ip/{ip}");
        let body: serde_json::Value = tokio::time::timeout(timeout, async {
            let resp = self.http.get(&url).send().await.ok()?;
            if !resp.status().is_success() {
                return None;
            }
            resp.json().await.ok()
        })
        .await
        .ok()??;
        parse_bgpview_asn(ip, &body)
    }
}

fn remaining_provider_budget(deadline: Instant) -> Option<Duration> {
    let now = Instant::now();
    if now >= deadline {
        return None;
    }
    Some((deadline - now).min(RETURN_ROUTE_ASN_PROVIDER_TIMEOUT))
}

pub fn parse_asn_json_value(raw: &serde_json::Value) -> i32 {
    if let Some(n) = raw.as_i64() {
        return if n > 0 { n as i32 } else { 0 };
    }
    if let Some(s) = raw.as_str() {
        let trimmed = s.trim();
        let digits = trimmed
            .strip_prefix("AS")
            .or_else(|| trimmed.strip_prefix("as"))
            .unwrap_or(trimmed);
        return digits.parse::<i32>().ok().filter(|&v| v > 0).unwrap_or(0);
    }
    if let Some(obj) = raw.as_object() {
        if let Some(n) = obj.get("asn").and_then(|v| v.as_i64()).filter(|&v| v > 0) {
            return n as i32;
        }
        if let Some(n) = obj.get("number").and_then(|v| v.as_i64()).filter(|&v| v > 0) {
            return n as i32;
        }
    }
    0
}

pub fn parse_bgpview_asn(ip: IpAddr, body: &serde_json::Value) -> Option<i32> {
    let prefixes = body.get("data")?.get("prefixes")?.as_array()?;
    let mut best_asn = 0i32;
    let mut best_mask: i32 = -1;
    for p in prefixes {
        let Some(cidr) = p.get("prefix").and_then(|v| v.as_str()) else {
            continue;
        };
        let Ok(net) = IpPrefix::parse(cidr) else {
            continue;
        };
        if !net.contains(ip) {
            continue;
        }
        let mut asn = p.get("asn").map(parse_asn_json_value).unwrap_or(0);
        if asn <= 0 {
            asn = p.get("origin_asn").map(parse_asn_json_value).unwrap_or(0);
        }
        let mask = net.mask_bits() as i32;
        if asn > 0 && mask > best_mask {
            best_asn = asn;
            best_mask = mask;
        }
    }
    if best_asn > 0 {
        Some(best_asn)
    } else {
        None
    }
}

pub fn cymru_query_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.origin.asn.cymru.com", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut nibbles = Vec::with_capacity(32);
            for b in v6.octets().iter().rev() {
                nibbles.push(format!("{:x}", b & 0x0f));
                nibbles.push(format!("{:x}", (b >> 4) & 0x0f));
            }
            format!("{}.origin6.asn.cymru.com", nibbles.join("."))
        }
    }
}

pub fn parse_cymru_txt_asn(texts: &[String]) -> Option<i32> {
    for text in texts {
        let cleaned = text.replace('|', " ");
        if let Some(first) = cleaned.split_whitespace().next() {
            let digits = first
                .strip_prefix("AS")
                .or_else(|| first.strip_prefix("as"))
                .unwrap_or(first);
            if let Ok(asn) = digits.parse::<i32>() {
                if asn > 0 {
                    return Some(asn);
                }
            }
        }
    }
    None
}

async fn lookup_asn_cymru(ip: IpAddr, timeout: Duration) -> Option<i32> {
    let qname = cymru_query_name(ip);
    let texts = dns_lookup_txt(&qname, timeout).await?;
    parse_cymru_txt_asn(&texts)
}

fn system_dns_servers() -> Vec<SocketAddr> {
    let mut out = Vec::new();
    if let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver") {
                if let Some(tok) = rest.split_whitespace().next() {
                    if let Ok(ip) = tok.parse::<IpAddr>() {
                        out.push(SocketAddr::new(ip, 53));
                    }
                }
            }
        }
    }
    if out.is_empty() {
        out.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
        out.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53));
    }
    out
}

async fn dns_lookup_txt(qname: &str, timeout: Duration) -> Option<Vec<String>> {
    static DNS_TXID: AtomicU64 = AtomicU64::new(0x1337);
    let txid = (DNS_TXID.fetch_add(1, Ordering::Relaxed) & 0xffff) as u16;
    let query = build_dns_txt_query(txid, qname)?;
    let servers = system_dns_servers();
    let deadline = Instant::now() + timeout;
    for server in servers {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let rem = deadline - now;
        let bind_addr = if server.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let Ok(sock) = tokio::net::UdpSocket::bind(bind_addr).await else {
            continue;
        };
        if sock.connect(server).await.is_err() {
            continue;
        }
        if sock.send(&query).await.is_err() {
            continue;
        }
        let mut buf = [0u8; 1500];
        let Ok(Ok(n)) = tokio::time::timeout(rem, sock.recv(&mut buf)).await else {
            continue;
        };
        if let Some(txts) = parse_dns_txt_response(&buf[..n], txid) {
            if !txts.is_empty() {
                return Some(txts);
            }
        }
    }
    None
}

fn build_dns_txt_query(txid: u16, qname: &str) -> Option<Vec<u8>> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&[0u8; 6]); // ANCOUNT/NSCOUNT/ARCOUNT=0
    for label in qname.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&16u16.to_be_bytes()); // QTYPE=TXT
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    Some(pkt)
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0;
    while pos < pkt.len() {
        let len = pkt[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            return Some(pos + 2);
        }
        pos += 1 + len as usize;
        jumps += 1;
        if jumps > 128 {
            return None;
        }
    }
    None
}

fn parse_dns_txt_response(pkt: &[u8], expected_txid: u16) -> Option<Vec<String>> {
    if pkt.len() < 12 {
        return None;
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    if txid != expected_txid {
        return None;
    }
    let rcode = pkt[3] & 0x0f;
    if rcode != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 4 > pkt.len() {
            return None;
        }
        pos += 4;
    }
    let mut out = Vec::new();
    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            return None;
        }
        if rtype == 16 {
            let end = pos + rdlen;
            let mut cur = pos;
            let mut combined = String::new();
            while cur < end {
                let slen = pkt[cur] as usize;
                cur += 1;
                if cur + slen > end {
                    break;
                }
                combined.push_str(&String::from_utf8_lossy(&pkt[cur..cur + slen]));
                cur += slen;
            }
            if !combined.is_empty() {
                out.push(combined);
            }
        }
        pos += rdlen;
    }
    Some(out)
}

pub(crate) async fn read_response_capped(
    mut resp: reqwest::Response,
    max_bytes: usize,
    err_too_large: &str,
) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(err_too_large.to_string());
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn write_file_atomically(path: &Path, data: &[u8]) -> Result<(), String> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("创建目录失败: {e}"))?;
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let base = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "rules.json".to_string());
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{base}.{}.{seq}.tmp", std::process::id()));

    let write_res = (|| -> Result<(), String> {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("创建临时规则文件失败: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(std::fs::Permissions::from_mode(0o644));
        }
        f.write_all(data)
            .map_err(|e| format!("写入临时规则文件失败: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("同步临时规则文件失败: {e}"))?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        #[cfg(windows)]
        {
            // On Windows, retry after removing existing destination if rename refused overwrite.
            if path.exists() && std::fs::remove_file(path).is_ok() {
                if std::fs::rename(&tmp, path).is_ok() {
                    return Ok(());
                }
            }
        }
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("替换规则文件失败: {e}"));
    }
    Ok(())
}

fn files_digest(ext: &Path, bgp: &Path) -> String {
    let mut h = Sha256::new();
    for p in [ext, bgp] {
        if let Ok(m) = std::fs::metadata(p) {
            h.update(p.to_string_lossy().as_bytes());
            h.update(m.len().to_le_bytes());
            if let Ok(mt) = m.modified() {
                if let Ok(d) = mt.duration_since(std::time::UNIX_EPOCH) {
                    h.update(d.as_nanos().to_le_bytes());
                }
            }
        }
    }
    hex::encode(h.finalize())
}

// ---- Public IP & Line Classification (1:1 port of Go return_route.go) ----

pub fn is_public_return_route_ip(value: &str) -> bool {
    let Ok(ip) = value.trim().parse::<IpAddr>() else {
        return false;
    };
    is_public_ip(ip)
}

pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_documentation()
    {
        return false;
    }
    // CGNAT 100.64.0.0/10
    if o[0] == 100 && (o[1] & 0xc0) == 0x40 {
        return false;
    }
    true
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_multicast() || ip.is_unspecified() {
        return false;
    }
    let seg0 = ip.segments()[0];
    // Unique local fc00::/7 or link-local fe80::/10
    if (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80 {
        return false;
    }
    true
}

#[derive(Debug, Clone)]
pub struct ReturnRouteSignature {
    pub ip: String,
    pub asn: i32,
    pub hidden: bool,
}

pub fn classify_return_route_signatures_with_rules(
    hops: &[ReturnRouteSignature],
    rules: &CompiledReturnRouteRules,
) -> (String, f64) {
    let (hops, hidden_hops) = prepare_signatures(hops);
    let has_cug = has_unicom_group(&hops, rules, "unicom_10099");
    let has_9929 = has_unicom_group(&hops, rules, "unicom_9929");
    let has_4837 = has_unicom_group(&hops, rules, "unicom_4837");

    for hop in &hops {
        match unicom_group(hop, rules) {
            Some("unicom_10099") => {
                if has_9929 {
                    return (
                        RETURN_ROUTE_LINE_CUG_VIP.to_string(),
                        rules.confidence("unicom_10099").min(rules.confidence("unicom_9929")),
                    );
                }
                if has_4837 {
                    return (
                        RETURN_ROUTE_LINE_CUG_OPTIMIZED.to_string(),
                        rules.confidence("unicom_10099").min(rules.confidence("unicom_4837")),
                    );
                }
                return (
                    RETURN_ROUTE_LINE_CUG_PENDING.to_string(),
                    pending_confidence(hidden_hops),
                );
            }
            Some("unicom_9929") => {
                if has_cug {
                    return (
                        RETURN_ROUTE_LINE_CUG_VIP.to_string(),
                        rules.confidence("unicom_10099").min(rules.confidence("unicom_9929")),
                    );
                }
                return ("9929".to_string(), rules.confidence("unicom_9929"));
            }
            _ => {}
        }
        if rules.has_signature("cmin2", hop) {
            return ("CMIN2".to_string(), rules.confidence("cmin2"));
        }
        if rules.has_signature("cmi", hop) {
            return ("CMI".to_string(), rules.confidence("cmi"));
        }
    }

    if let Some((line, conf)) = classify_cn2(&hops, hidden_hops, rules) {
        return (line, conf);
    }

    for hop in &hops {
        if rules.has_signature("telecom_163", hop) {
            return ("163".to_string(), rules.confidence("telecom_163"));
        }
        if unicom_group(hop, rules) == Some("unicom_4837") {
            return ("4837".to_string(), rules.confidence("unicom_4837"));
        }
        if rules.has_signature("cmnet", hop) {
            return ("CMNET".to_string(), rules.confidence("cmnet"));
        }
        if rules.has_prefix("telecom_163", &hop.ip) {
            return ("163".to_string(), rules.confidence("telecom_163_prefix"));
        }
    }
    ("UNKNOWN".to_string(), 0.0)
}

fn prepare_signatures(hops: &[ReturnRouteSignature]) -> (Vec<ReturnRouteSignature>, usize) {
    let mut prepared = Vec::with_capacity(hops.len());
    let mut hidden = 0usize;
    for hop in hops {
        let ip = hop.ip.trim();
        if hop.hidden || ip == "*" {
            hidden += 1;
            continue;
        }
        if !ip.is_empty() && !is_public_return_route_ip(ip) {
            continue;
        }
        if ip.is_empty() && hop.asn <= 0 {
            continue;
        }
        prepared.push(ReturnRouteSignature {
            ip: ip.to_string(),
            asn: hop.asn,
            hidden: false,
        });
    }
    (prepared, hidden)
}

fn pending_confidence(hidden_hops: usize) -> f64 {
    if hidden_hops >= 3 {
        0.4
    } else {
        0.5
    }
}

pub fn is_pending_return_route_line(line: &str) -> bool {
    line == RETURN_ROUTE_LINE_CN2_PENDING || line == RETURN_ROUTE_LINE_CUG_PENDING
}

fn unicom_group(hop: &ReturnRouteSignature, rules: &CompiledReturnRouteRules) -> Option<&'static str> {
    let groups = ["unicom_10099", "unicom_9929", "unicom_4837"];
    for g in groups {
        if rules.has_prefix(g, &hop.ip) {
            return Some(g);
        }
    }
    for g in groups {
        if rules.has_asn(g, hop.asn) {
            return Some(g);
        }
    }
    None
}

fn has_unicom_group(
    hops: &[ReturnRouteSignature],
    rules: &CompiledReturnRouteRules,
    group: &str,
) -> bool {
    hops.iter().any(|h| unicom_group(h, rules) == Some(group))
}

fn is_telecom_163_backbone_candidate(
    hop: &ReturnRouteSignature,
    rules: &CompiledReturnRouteRules,
) -> bool {
    let Ok(IpAddr::V4(v4)) = hop.ip.trim().parse::<IpAddr>() else {
        return false;
    };
    let o = v4.octets();
    if o[0] != 202 || o[1] != 97 {
        return false;
    }
    for &g in REQUIRED_ASN_GROUPS {
        if rules.has_prefix(g, &hop.ip) {
            return g == "telecom_163";
        }
    }
    rules.has_asn("telecom_163", hop.asn)
}

fn has_ambiguous_cn2_foreign_handoff(
    hops: &[ReturnRouteSignature],
    rules: &CompiledReturnRouteRules,
) -> bool {
    let mut has_handoff = false;
    for (idx, hop) in hops.iter().enumerate() {
        if let Ok(IpAddr::V4(v4)) = hop.ip.trim().parse::<IpAddr>() {
            let o = v4.octets();
            if o[0] == 218 && o[1] == 30 && o[2] == 48 && idx + 1 < hops.len() {
                has_handoff = true;
            }
        }
        if is_telecom_163_backbone_candidate(hop, rules) {
            return false;
        }
    }
    has_handoff
}

fn classify_cn2(
    hops: &[ReturnRouteSignature],
    hidden_hops: usize,
    rules: &CompiledReturnRouteRules,
) -> Option<(String, f64)> {
    let pending_conf = pending_confidence(hidden_hops);
    let first_cn2 = hops
        .iter()
        .position(|h| rules.has_signature("cn2_backbone", h));
    let Some(first_cn2) = first_cn2 else {
        if hidden_hops > 0 && has_ambiguous_cn2_foreign_handoff(hops, rules) {
            return Some((RETURN_ROUTE_LINE_CN2_PENDING.to_string(), pending_conf));
        }
        return None;
    };
    for hop in &hops[..first_cn2] {
        if rules.has_signature("cn2_global", hop) {
            return Some(("CN2 GIA".to_string(), rules.confidence("cn2_gia")));
        }
    }
    let mut cn2_count = 0usize;
    let mut first_telecom_after_cn2: Option<usize> = None;
    let mut first_163_backbone_after_cn2: Option<usize> = None;
    let mut telecom_163_backbone_count = 0usize;
    let mut telecom_163_backbone_transit_count = 0usize;
    for (idx, hop) in hops.iter().enumerate().skip(first_cn2) {
        if rules.has_signature("cn2_backbone", hop) {
            cn2_count += 1;
        }
        if idx > first_cn2 && rules.has_signature("telecom_163", hop) {
            if first_telecom_after_cn2.is_none() {
                first_telecom_after_cn2 = Some(idx);
            }
            if is_telecom_163_backbone_candidate(hop, rules) {
                if first_163_backbone_after_cn2.is_none() {
                    first_163_backbone_after_cn2 = Some(idx);
                }
                telecom_163_backbone_count += 1;
                if idx + 1 < hops.len() {
                    telecom_163_backbone_transit_count += 1;
                }
            }
        }
    }
    if telecom_163_backbone_transit_count >= 2 {
        let has_cn2_after = first_163_backbone_after_cn2
            .map(|i| {
                hops.iter()
                    .skip(i + 1)
                    .any(|h| rules.has_signature("cn2_backbone", h))
            })
            .unwrap_or(false);
        if !has_cn2_after {
            return Some(("CN2 GT".to_string(), rules.confidence("cn2_gt_strong")));
        }
    }
    if let Some(first_tel) = first_telecom_after_cn2 {
        if cn2_count >= 2 && telecom_163_backbone_count == 0 {
            let all_tel = hops[first_tel..]
                .iter()
                .all(|h| rules.has_signature("telecom_163", h));
            if first_tel + 1 == hops.len() || all_tel {
                return Some(("CN2 GIA".to_string(), rules.confidence("cn2_gia")));
            }
        }
        return Some((RETURN_ROUTE_LINE_CN2_PENDING.to_string(), pending_conf));
    }
    if cn2_count >= 2 {
        return Some(("CN2 GIA".to_string(), rules.confidence("cn2_gia")));
    }
    Some((RETURN_ROUTE_LINE_CN2_PENDING.to_string(), pending_conf))
}

// ---- Mainland Path & Baseline Classification (1:1 port of Go return_route_path.go) ----

#[derive(Debug, Clone)]
pub struct MainlandPathHop {
    pub ttl: i32,
    pub ip: String,
    pub asn: i32,
    pub prefix: String,
    pub timeout: bool,
    pub public: bool,
}

#[derive(Debug, Clone)]
pub struct MainlandProbeClassification {
    pub outcome: String,
    pub classified_line: String,
    pub line_state: String,
    pub signature: String,
    pub terminal_ttl: i32,
    pub terminal_anchor: String,
    pub target_reached: bool,
    pub baseline_version: i32,
    pub truncation_note: String,
    pub comparable: bool,
}

pub fn infer_target_reached(
    task_target: &str,
    ip_version: i32,
    result: &v2::RouteResultParams,
) -> (String, bool) {
    let mut resolved = result.resolved_target_ip.trim().to_string();
    if resolved.is_empty() {
        let cleaned = task_target.trim().trim_matches(|c| c == '[' || c == ']');
        if let Ok(ip) = cleaned.parse::<IpAddr>() {
            if (ip_version == 4 && ip.is_ipv4()) || (ip_version == 6 && ip.is_ipv6()) {
                resolved = ip.to_string();
            }
        }
    }
    if result.target_reached {
        return (resolved, true);
    }
    let Ok(dest) = resolved.parse::<IpAddr>() else {
        return (resolved, false);
    };
    for hop in &result.hops {
        if hop.timeout {
            continue;
        }
        if let Ok(ip) = hop.ip.trim().parse::<IpAddr>() {
            if ip == dest {
                return (resolved, true);
            }
        }
    }
    (resolved, false)
}

pub fn build_mainland_path_hops(
    hops: &[v2::RouteHop],
    asns: &HashMap<String, i32>,
) -> Vec<MainlandPathHop> {
    hops.iter()
        .map(|hop| {
            let ip = hop.ip.trim();
            if hop.timeout || ip.is_empty() {
                MainlandPathHop {
                    ttl: hop.ttl,
                    ip: String::new(),
                    asn: 0,
                    prefix: String::new(),
                    timeout: true,
                    public: false,
                }
            } else {
                MainlandPathHop {
                    ttl: hop.ttl,
                    ip: ip.to_string(),
                    asn: asns.get(ip).copied().unwrap_or(0),
                    prefix: mainland_ip_prefix(ip),
                    timeout: false,
                    public: is_public_return_route_ip(ip),
                }
            }
        })
        .collect()
}

fn mainland_ip_prefix(value: &str) -> String {
    let Ok(ip) = value.trim().parse::<IpAddr>() else {
        return String::new();
    };
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        IpAddr::V6(v6) => {
            let s = v6.to_string();
            let parts: Vec<&str> = s.split(':').collect();
            if parts.len() >= 3 {
                format!("{}:{}:{}::/48", parts[0], parts[1], parts[2])
            } else {
                format!("{s}/48")
            }
        }
    }
}

fn mainland_hop_key(hop: &MainlandPathHop) -> String {
    if hop.timeout || hop.ip.is_empty() {
        return format!("{} *", hop.ttl);
    }
    if hop.asn > 0 {
        return format!("{} AS{} {}", hop.ttl, hop.asn, hop.prefix);
    }
    if !hop.prefix.is_empty() {
        return format!("{} {}", hop.ttl, hop.prefix);
    }
    format!("{} {}", hop.ttl, hop.ip)
}

fn mainland_anchor_key(hop: &MainlandPathHop) -> String {
    if hop.timeout || hop.ip.is_empty() {
        return String::new();
    }
    if hop.asn > 0 && !hop.prefix.is_empty() {
        return format!("AS{} {}", hop.asn, hop.prefix);
    }
    if !hop.prefix.is_empty() {
        return hop.prefix.clone();
    }
    hop.ip.clone()
}

fn mainland_path_signature(path: &[MainlandPathHop]) -> String {
    path.iter()
        .filter(|h| !h.timeout && (h.public || h.asn > 0))
        .map(mainland_hop_key)
        .collect::<Vec<_>>()
        .join("|")
}

fn last_responding_ttl(path: &[MainlandPathHop]) -> i32 {
    for hop in path.iter().rev() {
        if !hop.timeout && !hop.ip.is_empty() {
            return hop.ttl;
        }
    }
    0
}

fn mainland_terminal_hop(
    path: &[MainlandPathHop],
    target_reached: bool,
    resolved: &str,
) -> (i32, String) {
    if target_reached && !resolved.trim().is_empty() {
        return (last_responding_ttl(path), format!("target {}", resolved.trim()));
    }
    for hop in path.iter().rev() {
        if hop.timeout || hop.ip.is_empty() {
            continue;
        }
        if hop.public || hop.asn > 0 {
            return (hop.ttl, mainland_anchor_key(hop));
        }
    }
    (0, String::new())
}

fn public_hop_count(path: &[MainlandPathHop]) -> usize {
    path.iter().filter(|h| h.public).count()
}

fn mainland_line_state(status: &ReturnRouteStatus, classified: &str, expected: &str) -> String {
    let mut cls = classified.trim();
    if cls == "UNKNOWN" {
        cls = "";
    }
    if status.state == "observing"
        && !status.candidate_line.trim().is_empty()
        && !is_pending_return_route_line(&status.candidate_line)
    {
        return MAINLAND_LINE_STATE_SWITCHING.to_string();
    }
    let current = status.current_line.trim();
    let ref_line = if !current.is_empty() {
        current.to_string()
    } else {
        super::normalize_return_route_line(expected)
    };
    if !cls.is_empty()
        && !ref_line.is_empty()
        && cls != ref_line
        && !is_pending_return_route_line(cls)
    {
        if status.state == "observing" {
            return MAINLAND_LINE_STATE_SWITCHING.to_string();
        }
        if status.state == "switched"
            && (!status.baseline_ready || status.baseline_line != status.current_line)
        {
            return MAINLAND_LINE_STATE_REBASING.to_string();
        }
    }
    if status.state == "switched"
        && (!status.baseline_ready || status.baseline_line != current)
    {
        return MAINLAND_LINE_STATE_REBASING.to_string();
    }
    MAINLAND_LINE_STATE_STABLE.to_string()
}

pub fn classify_mainland_reachability(
    agent_error: &str,
    path: &[MainlandPathHop],
    classified: &str,
    expected: &str,
    status: &ReturnRouteStatus,
    target_reached: bool,
    resolved: &str,
) -> MainlandProbeClassification {
    let cls = if classified.trim() == "UNKNOWN" {
        ""
    } else {
        classified.trim()
    };
    let (terminal_ttl, terminal_anchor) = mainland_terminal_hop(path, target_reached, resolved);
    let mut result = MainlandProbeClassification {
        outcome: String::new(),
        classified_line: cls.to_string(),
        line_state: mainland_line_state(status, cls, expected),
        signature: mainland_path_signature(path),
        terminal_ttl,
        terminal_anchor,
        target_reached,
        baseline_version: status.baseline_version,
        truncation_note: String::new(),
        comparable: false,
    };
    if !agent_error.trim().is_empty() {
        result.outcome = MAINLAND_OUTCOME_INVALID.to_string();
        return result;
    }
    if result.line_state == MAINLAND_LINE_STATE_SWITCHING {
        result.outcome = MAINLAND_OUTCOME_INDETERMINATE.to_string();
        return result;
    }
    if target_reached {
        result.comparable = true;
        result.outcome = if result.line_state == MAINLAND_LINE_STATE_REBASING {
            MAINLAND_OUTCOME_INDETERMINATE.to_string()
        } else {
            MAINLAND_OUTCOME_REACHABLE.to_string()
        };
        return result;
    }
    let baseline_ready = status.baseline_ready
        && !status.baseline_line.is_empty()
        && status.baseline_line == status.current_line.trim();
    if result.line_state == MAINLAND_LINE_STATE_REBASING || !baseline_ready {
        result.outcome = MAINLAND_OUTCOME_INDETERMINATE.to_string();
        result.comparable = public_hop_count(path) > 0 && !result.terminal_anchor.is_empty();
        return result;
    }
    if public_hop_count(path) == 0 {
        result.outcome = MAINLAND_OUTCOME_TRUNCATED.to_string();
        result.truncation_note = "全部跳点超时，未达到历史终点锚点".to_string();
        return result;
    }
    let (outcome, note) = compare_mainland_path_to_baseline(path, status);
    result.comparable = outcome == MAINLAND_OUTCOME_REACHABLE;
    result.outcome = outcome;
    result.truncation_note = note;
    result
}

fn compare_mainland_path_to_baseline(
    path: &[MainlandPathHop],
    status: &ReturnRouteStatus,
) -> (String, String) {
    let baseline_hops = parse_signature_hops(&status.baseline_route_signature);
    let terminal = status.baseline_terminal_anchor.trim();
    let mut reached_equivalent = false;
    let mut last_matched_ttl = 0;
    let mut max_current_ttl = 0;

    for hop in path {
        if hop.timeout || hop.ip.is_empty() {
            continue;
        }
        if hop.ttl > max_current_ttl {
            max_current_ttl = hop.ttl;
        }
        let anchor = mainland_anchor_key(hop);
        if !terminal.is_empty()
            && anchors_match(&anchor, terminal, hop)
            && hop.ttl >= status.baseline_terminal_ttl - 1
        {
            reached_equivalent = true;
        }
        if baseline_has_anchor(&baseline_hops, hop) && hop.ttl > last_matched_ttl {
            last_matched_ttl = hop.ttl;
        }
    }
    if status.baseline_terminal_ttl > 0 && max_current_ttl >= status.baseline_terminal_ttl {
        reached_equivalent = true;
    }
    if reached_equivalent {
        return (MAINLAND_OUTCOME_REACHABLE.to_string(), String::new());
    }
    let last_resp = last_responding_ttl(path);
    let trailing = trailing_timeouts(path, last_resp);
    let matched_earlier =
        last_matched_ttl > 0 && (status.baseline_terminal_ttl == 0 || last_matched_ttl < status.baseline_terminal_ttl);
    if matched_earlier
        && trailing >= MAINLAND_MIN_TRUNCATION_TIMEOUTS
        && baseline_hops.iter().any(|h| h.ttl > last_resp)
    {
        let note = if let Some(m) = baseline_hops
            .iter()
            .find(|h| h.ttl == last_matched_ttl)
            .map(mainland_anchor_key)
            .filter(|s| !s.is_empty())
        {
            format!("在 {m} 后提前截断")
        } else if !terminal.is_empty() {
            format!("未达到历史终点锚点 {terminal}")
        } else {
            "提前截断".to_string()
        };
        return (MAINLAND_OUTCOME_TRUNCATED.to_string(), note);
    }
    (MAINLAND_OUTCOME_INDETERMINATE.to_string(), String::new())
}

fn trailing_timeouts(path: &[MainlandPathHop], after_ttl: i32) -> i32 {
    let mut count = 0;
    for hop in path {
        if hop.ttl <= after_ttl {
            continue;
        }
        if hop.timeout || hop.ip.is_empty() {
            count += 1;
        } else {
            return 0;
        }
    }
    count
}

fn anchors_match(anchor: &str, terminal: &str, hop: &MainlandPathHop) -> bool {
    if anchor.is_empty() || terminal.is_empty() {
        return false;
    }
    if anchor == terminal {
        return true;
    }
    if !hop.prefix.is_empty() && terminal.contains(&hop.prefix) {
        return true;
    }
    if hop.asn > 0 && terminal.contains(&format!("AS{}", hop.asn)) {
        return true;
    }
    false
}

fn parse_signature_hops(sig: &str) -> Vec<MainlandPathHop> {
    let mut out = Vec::new();
    for part in sig.split('|') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = p.split_whitespace().collect();
        if tokens.len() >= 3 && tokens[1].starts_with("AS") {
            if let (Ok(ttl), Ok(asn)) = (
                tokens[0].parse::<i32>(),
                tokens[1].trim_start_matches("AS").parse::<i32>(),
            ) {
                out.push(MainlandPathHop {
                    ttl,
                    ip: String::new(),
                    asn,
                    prefix: tokens[2].to_string(),
                    timeout: false,
                    public: true,
                });
                continue;
            }
        }
        if tokens.len() >= 2 && tokens[1] != "*" {
            if let Ok(ttl) = tokens[0].parse::<i32>() {
                out.push(MainlandPathHop {
                    ttl,
                    ip: String::new(),
                    asn: 0,
                    prefix: tokens[1].to_string(),
                    timeout: false,
                    public: true,
                });
            }
        }
    }
    out
}

fn baseline_has_anchor(baseline: &[MainlandPathHop], hop: &MainlandPathHop) -> bool {
    let anchor = mainland_anchor_key(hop);
    baseline.iter().any(|item| {
        mainland_anchor_key(item) == anchor
            || (!item.prefix.is_empty() && item.prefix == hop.prefix)
    })
}

pub fn update_mainland_baseline(
    status: &mut ReturnRouteStatus,
    class: &MainlandProbeClassification,
    stable_line: &str,
    now: DateTime<Utc>,
) {
    if class.line_state == MAINLAND_LINE_STATE_SWITCHING {
        return;
    }
    let line = stable_line.trim();
    if line.is_empty() || is_pending_return_route_line(line) {
        return;
    }
    if class.outcome == MAINLAND_OUTCOME_TRUNCATED || class.outcome == MAINLAND_OUTCOME_INVALID {
        return;
    }
    if !class.target_reached && class.terminal_anchor.is_empty() {
        return;
    }
    if status.baseline_ready
        && status.baseline_line == line
        && class.outcome != MAINLAND_OUTCOME_REACHABLE
        && !class.target_reached
    {
        return;
    }
    if !status.baseline_line.is_empty() && status.baseline_line != line {
        status.baseline_ready = false;
        status.baseline_recent.clear();
        status.baseline_version += 1;
    }
    status.baseline_line = line.to_string();
    let recent = append_recent_anchor(&status.baseline_recent, &class.terminal_anchor);
    status.baseline_recent = recent.clone();
    if class.target_reached {
        mark_baseline_ready(status, class, true, now);
        return;
    }
    if elect_anchor(&recent) == class.terminal_anchor
        || count_recent_anchor(&recent, &class.terminal_anchor) >= MAINLAND_ANCHOR_HITS
    {
        mark_baseline_ready(status, class, false, now);
    }
}

fn mark_baseline_ready(
    status: &mut ReturnRouteStatus,
    class: &MainlandProbeClassification,
    target_reached: bool,
    now: DateTime<Utc>,
) {
    status.baseline_ready = true;
    status.baseline_target_reached = target_reached;
    status.baseline_terminal_ttl = class.terminal_ttl;
    status.baseline_terminal_anchor = class.terminal_anchor.clone();
    status.baseline_route_signature = class.signature.clone();
    status.baseline_updated_at = Some(now);
    if status.baseline_version == 0 {
        status.baseline_version = 1;
    }
}

fn append_recent_anchor(raw: &str, anchor: &str) -> String {
    let a = anchor.trim();
    if a.is_empty() {
        return raw.to_string();
    }
    let mut items: Vec<String> = serde_json::from_str(raw).unwrap_or_default();
    items.push(a.to_string());
    if items.len() > MAINLAND_RECENT_PATH_LIMIT {
        let drop = items.len() - MAINLAND_RECENT_PATH_LIMIT;
        items.drain(0..drop);
    }
    serde_json::to_string(&items).unwrap_or_else(|_| "[]".to_string())
}

fn count_recent_anchor(raw: &str, anchor: &str) -> usize {
    let items: Vec<String> = serde_json::from_str(raw).unwrap_or_default();
    let start = items.len().saturating_sub(MAINLAND_ANCHOR_WINDOW);
    items[start..].iter().filter(|x| x.as_str() == anchor).count()
}

fn elect_anchor(raw: &str) -> String {
    let items: Vec<String> = serde_json::from_str(raw).unwrap_or_default();
    let start = items.len().saturating_sub(MAINLAND_ANCHOR_WINDOW);
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for x in &items[start..] {
        *counts.entry(x.as_str()).or_insert(0) += 1;
    }
    let mut best = "";
    let mut best_cnt = 0usize;
    for (k, v) in counts {
        if v > best_cnt {
            best = k;
            best_cnt = v;
        }
    }
    if best_cnt >= MAINLAND_ANCHOR_HITS {
        best.to_string()
    } else {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_rule_doc() -> ReturnRouteRuleDocument {
        let mut asn_groups = BTreeMap::new();
        let mut prefix_groups = BTreeMap::new();
        for (i, &g) in REQUIRED_ASN_GROUPS.iter().enumerate() {
            asn_groups.insert(g.to_string(), vec![1000 + i as i32]);
            prefix_groups.insert(g.to_string(), Vec::new());
        }
        let mut confidence = BTreeMap::new();
        for &k in REQUIRED_CONFIDENCE_KEYS {
            confidence.insert(k.to_string(), 0.9);
        }
        ReturnRouteRuleDocument {
            schema_version: RETURN_ROUTE_RULE_SCHEMA_VERSION,
            rule_version: "test-1".to_string(),
            asn_groups,
            prefix_groups,
            confidence,
        }
    }

    #[test]
    fn p1_4_lpm_and_manual_over_bgp_deduplication() {
        let mut doc = sample_rule_doc();
        // Manual rule claims more-specific /24 for cn2_backbone and exact /24 for cmin2
        doc.prefix_groups
            .get_mut("cn2_backbone")
            .unwrap()
            .push("59.43.130.0/24".to_string());
        doc.prefix_groups
            .get_mut("cmin2")
            .unwrap()
            .push("223.120.1.0/24".to_string());

        let mut bgp = HashMap::new();
        // BGP claims wider /16 for telecom_163 AND exact duplicate /24 for cmi (should be skipped)
        bgp.insert(
            "telecom_163".to_string(),
            vec![IpPrefix::parse("59.43.0.0/16").unwrap()],
        );
        bgp.insert(
            "cmi".to_string(),
            vec![IpPrefix::parse("223.120.1.0/24").unwrap()],
        );

        let compiled = build_compiled(doc, Some(&bgp)).expect("compile merged rules");
        // LPM: 59.43.130.5 must match ONLY cn2_backbone (/24), NOT telecom_163 (/16)
        assert!(compiled.has_prefix("cn2_backbone", "59.43.130.5"));
        assert!(!compiled.has_prefix("telecom_163", "59.43.130.5"));
        // Outside /24 falls back to BGP /16
        assert!(compiled.has_prefix("telecom_163", "59.43.200.5"));
        // Exact duplicate CIDR: manual cmin2 wins and BGP cmi entry is skipped (total CIDRs = 3, not 4)
        assert!(compiled.has_prefix("cmin2", "223.120.1.9"));
        assert!(!compiled.has_prefix("cmi", "223.120.1.9"));
        assert_eq!(compiled.cidr_rule_count, 3);
    }

    #[test]
    fn p1_6_cymru_and_bgpview_lpm_parsing() {
        assert_eq!(
            cymru_query_name("59.43.130.1".parse().unwrap()),
            "1.130.43.59.origin.asn.cymru.com"
        );
        assert_eq!(
            cymru_query_name("2001:db8::1".parse().unwrap()),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.origin6.asn.cymru.com"
        );
        assert_eq!(
            parse_cymru_txt_asn(&["4809 | 59.43.0.0/16 | CN | apnic | 2005-01-01".to_string()]),
            Some(4809)
        );
        assert_eq!(
            parse_cymru_txt_asn(&["AS58807 | 223.120.0.0/16 | CN".to_string()]),
            Some(58807)
        );

        // BGPView: aggregate /16 listed first, more-specific /24 with origin_asn fallback listed second
        let body = serde_json::json!({
            "status": "ok",
            "data": {
                "prefixes": [
                    {"prefix": "59.43.0.0/16", "asn": {"asn": 4134}},
                    {"prefix": "59.43.130.0/24", "asn": null, "origin_asn": "AS4809"}
                ]
            }
        });
        assert_eq!(
            parse_bgpview_asn("59.43.130.5".parse().unwrap(), &body),
            Some(4809)
        );
    }

    #[test]
    fn p2_1_strict_manual_and_bgp_rule_validation() {
        let base = sample_rule_doc();
        let valid_bytes = serde_json::to_vec(&base).unwrap();
        assert!(compile_return_route_rules(&valid_bytes).is_ok());

        // Unknown top-level field rejected
        let mut raw_val = serde_json::to_value(&base).unwrap();
        raw_val["extra_unknown_field"] = serde_json::json!(true);
        assert!(compile_return_route_rules(&serde_json::to_vec(&raw_val).unwrap()).is_err());

        // Unknown group name rejected
        let mut bad_group = base.clone();
        bad_group.asn_groups.insert("rogue_group".into(), vec![99999]);
        assert!(compile_return_route_rules(&serde_json::to_vec(&bad_group).unwrap()).is_err());

        // Cross-group duplicate ASN rejected
        let mut dup_asn = base.clone();
        dup_asn.asn_groups.get_mut("cmi").unwrap().push(1000); // already in cmin2
        assert!(compile_return_route_rules(&serde_json::to_vec(&dup_asn).unwrap()).is_err());

        // Cross-group duplicate CIDR rejected
        let mut dup_cidr = base.clone();
        dup_cidr.prefix_groups.get_mut("cmin2").unwrap().push("1.2.3.0/24".into());
        dup_cidr.prefix_groups.get_mut("cmi").unwrap().push("1.2.3.0/24".into());
        assert!(compile_return_route_rules(&serde_json::to_vec(&dup_cidr).unwrap()).is_err());

        // confidence == 0.0 rejected
        let mut zero_conf = base.clone();
        *zero_conf.confidence.get_mut("cmin2").unwrap() = 0.0;
        assert!(compile_return_route_rules(&serde_json::to_vec(&zero_conf).unwrap()).is_err());

        // BGP: empty source rejected, invalid CIDR rejected, duplicate CIDR rejected
        let mut bgp_groups = BTreeMap::new();
        for &g in REQUIRED_ASN_GROUPS {
            bgp_groups.insert(g.to_string(), Vec::<String>::new());
        }
        let empty_src = ReturnRouteBGPRuleDocument {
            schema_version: 1,
            generated_at: Utc::now(),
            source: "  ".into(),
            prefix_groups: bgp_groups.clone(),
        };
        assert!(compile_bgp_rules(&serde_json::to_vec(&empty_src).unwrap()).is_err());

        let mut bad_cidr_groups = bgp_groups.clone();
        bad_cidr_groups.get_mut("cmi").unwrap().push("not-a-cidr".into());
        let bad_cidr = ReturnRouteBGPRuleDocument {
            schema_version: 1,
            generated_at: Utc::now(),
            source: "bgp-test".into(),
            prefix_groups: bad_cidr_groups,
        };
        assert!(compile_bgp_rules(&serde_json::to_vec(&bad_cidr).unwrap()).is_err());

        let mut dup_bgp_groups = bgp_groups;
        dup_bgp_groups.get_mut("cmin2").unwrap().push("8.8.8.0/24".into());
        dup_bgp_groups.get_mut("cmi").unwrap().push("8.8.8.0/24".into());
        let dup_bgp = ReturnRouteBGPRuleDocument {
            schema_version: 1,
            generated_at: Utc::now(),
            source: "bgp-test".into(),
            prefix_groups: dup_bgp_groups,
        };
        assert!(compile_bgp_rules(&serde_json::to_vec(&dup_bgp).unwrap()).is_err());
    }
}
