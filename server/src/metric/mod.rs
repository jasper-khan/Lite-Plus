pub mod sql_backend;
pub mod store;
pub mod tdigest;
pub mod v9_codec;

use std::collections::BTreeMap;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use store::MetricStore;
pub use tdigest::TDigest;

pub const SQLITE_MERGED_PING_LATENCY_METRIC: &str = "ping.latency_ms";
pub const SQLITE_VIRTUAL_PING_LOSS_METRIC: &str = "ping.loss";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Driver {
    #[serde(rename = "sqlite")]
    SQLite,
    #[serde(rename = "mysql")]
    MySQL,
    #[serde(rename = "postgresql")]
    PostgreSQL,
}

impl Driver {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SQLite => "sqlite",
            Self::MySQL => "mysql",
            Self::PostgreSQL => "postgresql",
        }
    }

    pub fn maintenance_action(&self) -> MaintenanceAction {
        match self {
            Self::SQLite => MaintenanceAction::Vacuum,
            Self::MySQL => MaintenanceAction::Optimize,
            Self::PostgreSQL => MaintenanceAction::VacuumFull,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MaintenanceAction {
    #[serde(rename = "vacuum")]
    Vacuum,
    #[serde(rename = "optimize")]
    Optimize,
    #[serde(rename = "vacuum_full")]
    VacuumFull,
}

impl MaintenanceAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Vacuum => "vacuum",
            Self::Optimize => "optimize",
            Self::VacuumFull => "vacuum_full",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MetricType {
    #[serde(rename = "gauge")]
    Gauge,
    #[serde(rename = "counter")]
    Counter,
    #[serde(rename = "histogram")]
    Histogram,
}

impl MetricType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Gauge => "gauge",
            Self::Counter => "counter",
            Self::Histogram => "histogram",
        }
    }

    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "gauge" => Some(Self::Gauge),
            "counter" => Some(Self::Counter),
            "histogram" => Some(Self::Histogram),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    Asc,
    Desc,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Aggregation {
    Avg,
    Min,
    Max,
    Sum,
    Count,
    First,
    Last,
    Rate,
    StdDev,
    Percentile(String),
    PingLossAvg,
    PingLossSum,
    PingLossMin,
    PingLossMax,
    PingLossFirst,
    PingLossLast,
    PingLossStdDev,
    PingLossRate,
    PingLossPercentile(String),
}

impl Aggregation {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "avg" => Ok(Self::Avg),
            "min" => Ok(Self::Min),
            "max" => Ok(Self::Max),
            "sum" => Ok(Self::Sum),
            "count" => Ok(Self::Count),
            "first" => Ok(Self::First),
            "last" => Ok(Self::Last),
            "rate" => Ok(Self::Rate),
            "stddev" => Ok(Self::StdDev),
            other => {
                if parse_percentile_str(other).is_some() {
                    Ok(Self::Percentile(other.to_string()))
                } else {
                    Err(format!("unsupported aggregation {s:?}"))
                }
            }
        }
    }

    pub fn is_percentile(&self) -> bool {
        matches!(self, Self::Percentile(_) | Self::PingLossPercentile(_))
    }

    pub fn percentile_fraction(&self) -> Option<f64> {
        match self {
            Self::Percentile(s) => parse_percentile_str(s),
            _ => None,
        }
    }

    pub fn ping_loss_percentile_fraction(&self) -> Option<f64> {
        match self {
            Self::PingLossPercentile(s) => parse_percentile_str(s),
            _ => None,
        }
    }

    pub fn is_ping_loss_internal(&self) -> bool {
        matches!(
            self,
            Self::PingLossAvg
                | Self::PingLossSum
                | Self::PingLossMin
                | Self::PingLossMax
                | Self::PingLossFirst
                | Self::PingLossLast
                | Self::PingLossStdDev
                | Self::PingLossRate
                | Self::PingLossPercentile(_)
        )
    }

    pub fn to_ping_loss_physical(&self) -> Self {
        match self {
            Self::Avg => Self::PingLossAvg,
            Self::Sum => Self::PingLossSum,
            Self::Min => Self::PingLossMin,
            Self::Max => Self::PingLossMax,
            Self::First => Self::PingLossFirst,
            Self::Last => Self::PingLossLast,
            Self::StdDev => Self::PingLossStdDev,
            Self::Rate => Self::PingLossRate,
            Self::Count => Self::Count,
            Self::Percentile(s) => Self::PingLossPercentile(s.clone()),
            other => other.clone(),
        }
    }
}

pub fn parse_percentile_str(s: &str) -> Option<f64> {
    let bytes = s.as_bytes();
    if bytes.len() < 2 || (bytes[0] != b'p' && bytes[0] != b'P') {
        return None;
    }
    let pct: f64 = s[1..].parse().ok()?;
    if !pct.is_finite() || pct <= 0.0 || pct >= 100.0 {
        return None;
    }
    Some(pct / 100.0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Definition {
    pub name: String,
    pub r#type: MetricType,
    #[serde(default)]
    pub unit: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub retention_days: i32,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    #[serde(default)]
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub updated_at: DateTime<Utc>,
}

impl Definition {
    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("metric name is required".to_string());
        }
        if self.retention_days < 0 {
            return Err("retention days cannot be negative".to_string());
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct Point {
    pub metric_name: String,
    pub entity_id: String,
    pub timestamp: DateTime<Utc>,
    pub value: f64,
    pub tags: BTreeMap<String, String>,
    pub labels: BTreeMap<String, String>,
    pub created_at: i64,
}

impl Point {
    pub fn new(
        metric_name: impl Into<String>,
        entity_id: impl Into<String>,
        timestamp: DateTime<Utc>,
        value: f64,
    ) -> Self {
        Self {
            metric_name: metric_name.into(),
            entity_id: entity_id.into(),
            timestamp,
            value,
            tags: BTreeMap::new(),
            labels: BTreeMap::new(),
            created_at: 0,
        }
    }

    pub fn with_tags(mut self, tags: BTreeMap<String, String>) -> Self {
        self.tags = tags;
        self
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.metric_name.trim().is_empty() {
            return Err("point metric_name is required".to_string());
        }
        if self.entity_id.trim().is_empty() {
            return Err("point entity_id is required".to_string());
        }
        if !self.value.is_finite() {
            return Err("point value must be finite".to_string());
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct Query {
    pub metric_name: String,
    pub entity_id: String,
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub tags: BTreeMap<String, String>,
    pub order: Order,
    pub limit: usize,
    pub offset: usize,
}

impl Default for Query {
    fn default() -> Self {
        Self {
            metric_name: String::new(),
            entity_id: String::new(),
            start: DateTime::UNIX_EPOCH,
            end: Utc::now(),
            tags: BTreeMap::new(),
            order: Order::Asc,
            limit: 0,
            offset: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AggregateQuery {
    pub query: Query,
    pub aggregation: Aggregation,
    pub interval: Duration,
    pub preserve_series: bool,
    pub omit_tags: bool,
    pub bucket_limit: usize,
    pub bucket_offset: usize,
}

impl AggregateQuery {
    pub fn validate(&self) -> Result<(), String> {
        if self.query.metric_name.trim().is_empty() {
            return Err("metric name is required".to_string());
        }
        if self.interval.as_nanos() == 0 {
            return Err("aggregate interval must be positive".to_string());
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct AggregatePoint {
    pub metric_name: String,
    pub entity_id: String,
    pub bucket: DateTime<Utc>,
    pub value: f64,
    pub count: usize,
    pub tags: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default)]
pub struct PingDistribution {
    pub p50: f64,
    pub p99: f64,
    pub stddev: f64,
    pub ok: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SeriesSummary {
    pub avg: Vec<AggregatePoint>,
    pub min: Vec<AggregatePoint>,
    pub max: Vec<AggregatePoint>,
    pub last: Vec<AggregatePoint>,
    pub p50: Vec<AggregatePoint>,
    pub p99: Vec<AggregatePoint>,
    pub stddev: Vec<AggregatePoint>,
    pub loss: Vec<AggregatePoint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EntityTagValue {
    pub entity_id: String,
    pub tag_value: String,
}

#[derive(Debug, Clone, Copy)]
pub struct RollupTier {
    pub interval: Duration,
    pub retention: Duration,
}

#[derive(Debug, Clone, Default)]
pub struct RollupPolicy {
    pub raw_retention: Duration,
    pub tiers: Vec<RollupTier>,
    pub compression: f64,
}

impl RollupPolicy {
    pub fn enabled(&self) -> bool {
        !self.tiers.is_empty()
    }

    pub fn compression(&self) -> f64 {
        if self.compression <= 1.0 {
            100.0
        } else {
            self.compression
        }
    }

    pub fn raw_cutoff(&self, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        if self.raw_retention.is_zero() || self.tiers.is_empty() {
            return None;
        }
        let cutoff = now - chrono::Duration::from_std(self.raw_retention).ok()?;
        let interval = self.tiers[0].interval.as_nanos() as i64;
        let aligned = floor_div_nano(dt_to_nano(cutoff), interval);
        Some(nano_to_dt(aligned))
    }

    pub fn with_metric_retention(&self, retention: Duration) -> Self {
        if retention.is_zero() || self.tiers.is_empty() {
            return self.clone();
        }
        let mut out_tiers: Vec<RollupTier> = Vec::with_capacity(self.tiers.len());
        for (i, mut tier) in self.tiers.iter().copied().enumerate() {
            if i == self.tiers.len() - 1 || tier.retention > retention {
                tier.retention = retention;
            }
            if let Some(last) = out_tiers.last() {
                if tier.retention <= last.retention {
                    continue;
                }
            }
            out_tiers.push(tier);
        }
        Self {
            raw_retention: self.raw_retention,
            tiers: out_tiers,
            compression: self.compression,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.tiers.is_empty() {
            return Ok(());
        }
        let mut prev: Option<RollupTier> = None;
        for (i, tr) in self.tiers.iter().enumerate() {
            if tr.interval.is_zero() {
                return Err(format!("tier {i} interval must be positive"));
            }
            if tr.retention.is_zero() {
                return Err(format!("tier {i} retention must be positive"));
            }
            if i == 0 {
                if !self.raw_retention.is_zero() && self.raw_retention < tr.interval * 2 {
                    return Err(
                        "raw retention must be >= 2x the finest tier interval".to_string()
                    );
                }
            } else if let Some(p) = prev {
                if tr.interval <= p.interval {
                    return Err(format!(
                        "tier {i} interval must be larger than tier {}",
                        i - 1
                    ));
                }
                if tr.interval.as_nanos() % p.interval.as_nanos() != 0 {
                    return Err(format!(
                        "tier {i} interval must be a multiple of tier {} interval",
                        i - 1
                    ));
                }
                if tr.retention < p.retention {
                    return Err(format!(
                        "tier {i} retention must be >= tier {} retention",
                        i - 1
                    ));
                }
            }
            prev = Some(*tr);
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub driver: Driver,
    pub dsn: String,
    pub table_prefix: String,
    pub auto_migrate: bool,
    pub max_open_conns: u32,
    pub max_idle_conns: u32,
    pub connect_timeout: Duration,
    pub sqlite_cache_size_kb: u32,
    pub rollup_policy: RollupPolicy,
}

impl Config {
    pub fn default_sqlite(dsn: impl Into<String>) -> Self {
        Self {
            driver: Driver::SQLite,
            dsn: dsn.into(),
            table_prefix: "metric_".to_string(),
            auto_migrate: true,
            max_open_conns: 1,
            max_idle_conns: 1,
            connect_timeout: Duration::from_secs(10),
            sqlite_cache_size_kb: 4096,
            rollup_policy: RollupPolicy::default(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.dsn.trim().is_empty() {
            return Err("dsn is required".to_string());
        }
        if self.driver == Driver::MySQL {
            sanitize_mysql_dsn(&self.dsn)?;
        }
        if self.table_prefix.is_empty() {
            return Err("table prefix cannot be empty".to_string());
        }
        if !self
            .table_prefix
            .chars()
            .all(|c| c == '_' || c.is_ascii_alphanumeric())
        {
            return Err("table prefix must contain only letters, digits, and underscores".to_string());
        }
        self.rollup_policy.validate()
    }
}

pub fn sanitize_mysql_dsn(dsn: &str) -> Result<String, String> {
    let trimmed = dsn.trim();
    if trimmed.is_empty() {
        return Err("invalid mysql dsn: empty".to_string());
    }
    if let Some((_, raw_query)) = trimmed.split_once('?') {
        for pair in raw_query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let raw_key = pair.split('=').next().unwrap_or("");
            let decoded = percent_encoding::percent_decode_str(raw_key)
                .decode_utf8_lossy()
                .trim()
                .to_string();
            if decoded.eq_ignore_ascii_case("allowAllFiles") {
                return Err("mysql allowAllFiles parameter is not permitted".to_string());
            }
        }
    }
    if trimmed.to_ascii_lowercase().contains("allowallfiles") {
        return Err("mysql allowAllFiles parameter is not permitted".to_string());
    }
    Ok(trimmed.to_string())
}

pub const STANDARD_QUERY_INTERVALS: &[Duration] = &[
    Duration::from_secs(1),
    Duration::from_secs(5),
    Duration::from_secs(10),
    Duration::from_secs(15),
    Duration::from_secs(30),
    Duration::from_secs(60),
    Duration::from_secs(120),
    Duration::from_secs(300),
    Duration::from_secs(600),
    Duration::from_secs(900),
    Duration::from_secs(1800),
    Duration::from_secs(3600),
    Duration::from_secs(7200),
    Duration::from_secs(10800),
    Duration::from_secs(21600),
    Duration::from_secs(43200),
    Duration::from_secs(86400),
];

pub fn floor_standard_interval(interval: Duration) -> Duration {
    let mut selected = STANDARD_QUERY_INTERVALS[0];
    for &candidate in STANDARD_QUERY_INTERVALS {
        if candidate > interval {
            break;
        }
        selected = candidate;
    }
    selected
}

pub fn ceil_standard_interval(interval: Duration) -> Duration {
    for &candidate in STANDARD_QUERY_INTERVALS {
        if candidate >= interval {
            return candidate;
        }
    }
    let day = *STANDARD_QUERY_INTERVALS.last().unwrap();
    let nanos = interval.as_nanos();
    let day_nanos = day.as_nanos();
    let mult = ((nanos - 1) / day_nanos) + 1;
    Duration::from_nanos((mult * day_nanos) as u64)
}

pub fn compatible_series_interval(
    policy: &RollupPolicy,
    start: DateTime<Utc>,
    now: DateTime<Utc>,
    interval: Duration,
) -> Duration {
    if interval.is_zero() || !policy.enabled() {
        return interval;
    }
    let Some(raw_cutoff) = policy.raw_cutoff(now) else {
        return interval;
    };
    if start >= raw_cutoff {
        return interval;
    }
    let mut fallback: Option<RollupTier> = None;
    for &tier in &policy.tiers {
        fallback = Some(tier);
        let tier_cutoff = now - chrono::Duration::from_std(tier.retention).unwrap_or_default();
        if tier_cutoff > start {
            continue;
        }
        return align_up_interval(interval, tier.interval);
    }
    if let Some(fb) = fallback {
        return align_up_interval(interval, fb.interval);
    }
    interval
}

fn align_up_interval(interval: Duration, tier_interval: Duration) -> Duration {
    if interval < tier_interval {
        return tier_interval;
    }
    let rem = interval.as_nanos() % tier_interval.as_nanos();
    if rem != 0 {
        Duration::from_nanos((interval.as_nanos() + tier_interval.as_nanos() - rem) as u64)
    } else {
        interval
    }
}

pub fn encode_string_map(m: &BTreeMap<String, String>) -> String {
    let raw = serde_json::to_string(m).unwrap_or_else(|_| "{}".to_string());
    // Match Go encoding/json HTML-safe escaping (<, >, &, U+2028, U+2029) so tags_hash
    // and stored JSON match Go 0.2.2 byte-for-byte.
    if !raw
        .chars()
        .any(|c| matches!(c, '<' | '>' | '&' | '\u{2028}' | '\u{2029}'))
    {
        return raw;
    }
    let mut out = String::with_capacity(raw.len() + 16);
    for ch in raw.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            other => out.push(other),
        }
    }
    out
}

pub fn decode_string_map(s: &str) -> Result<BTreeMap<String, String>, String> {
    if s.trim().is_empty() {
        return Ok(BTreeMap::new());
    }
    serde_json::from_str(s).map_err(|e| format!("decode json map: {e}"))
}

pub fn tags_fingerprint(tags: &BTreeMap<String, String>) -> (String, String) {
    // BTreeMap serializes keys in deterministic sorted order, identical to Go encoding/json.
    let canonical = encode_string_map(tags);
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    let hash = hex::encode(hasher.finalize());
    (hash, canonical)
}

pub fn floor_div_nano(nano: i64, size: i64) -> i64 {
    if size <= 0 {
        return nano;
    }
    let rem = ((nano % size) + size) % size;
    nano - rem
}

pub fn align_rollup_retention_cutoff(cutoff: DateTime<Utc>, interval: Duration) -> DateTime<Utc> {
    let size = interval.as_nanos() as i64;
    if size <= 0 {
        return cutoff;
    }
    nano_to_dt(floor_div_nano(dt_to_nano(cutoff), size))
}

pub fn dt_to_nano(dt: DateTime<Utc>) -> i64 {
    dt.timestamp_nanos_opt()
        .unwrap_or_else(|| dt.timestamp().saturating_mul(1_000_000_000))
}

pub fn nano_to_dt(nano: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_nanos(nano)
}

pub fn is_builtin_non_quantile_metric(name: &str) -> bool {
    matches!(
        name,
        "cpu.usage"
            | "gpu.usage"
            | "gpu.device.usage"
            | "gpu.memory.used"
            | "gpu.memory.total"
            | "gpu.temperature"
            | "memory.used"
            | "swap.used"
            | "load.average"
            | "disk.used"
            | "net.in.rate"
            | "net.out.rate"
            | "net.total.up"
            | "net.total.down"
            | "traffic.up"
            | "traffic.down"
            | "process.count"
            | "connections.tcp"
            | "connections.udp"
    )
}
