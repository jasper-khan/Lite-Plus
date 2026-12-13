use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use sha2::{Digest, Sha256};

use crate::metric::sql_backend::{ExternalPool, StoredRollupRow, TableNames};
use crate::metric::tdigest::{TDigest, DEFAULT_TDIGEST_COMPRESSION};
use crate::metric::v9_codec::{
    decode_stored_point_block, decode_stored_rollup_block, encode_point_block_v6,
    encode_rollup_block_v9, BlockPoint, EncodedPointBlock, EncodedRollupBlock, RollupRecord,
    SQLITE_STORAGE_VERSION_CURRENT, SQLITE_V4_BLOCK_POINT_LIMIT, SQLITE_V4_ROLLUP_BLOCK_LIMIT,
};
use crate::metric::{
    align_rollup_retention_cutoff, compatible_series_interval, decode_string_map, dt_to_nano,
    encode_string_map, floor_div_nano, is_builtin_non_quantile_metric, nano_to_dt,
    tags_fingerprint, AggregatePoint, AggregateQuery, Aggregation, Config, Definition, Driver,
    EntityTagValue, MaintenanceAction, MetricType, Order, PingDistribution, Point, Query,
    RollupPolicy, SeriesSummary, SqliteFileSizes, SQLITE_MERGED_PING_LATENCY_METRIC,
    SQLITE_VIRTUAL_PING_LOSS_METRIC,
};

const SQLITE_V4_HOT_WINDOW_SECS: i64 = 5 * 60;
pub(crate) const HOUR_NANO: i64 = 3_600_000_000_000;

pub(crate) fn obsolete_rollup_intervals(metric_name: &str, intervals: Vec<Duration>) -> Vec<Duration> {
    if metric_name != SQLITE_MERGED_PING_LATENCY_METRIC {
        return intervals;
    }
    intervals
        .into_iter()
        .filter(|d| *d != Duration::from_secs(3600))
        .collect()
}

#[derive(Debug, Clone)]
struct SeriesInfo {
    id: i64,
    metric_name: String,
    entity_id: String,
    tags_hash: String,
    tags_json: String,
    tags: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct RollupKey {
    bucket: i64,
    entity_id: String,
    tags_hash: String,
}

#[derive(Debug, Clone)]
pub(crate) struct RollupBucket {
    pub(crate) count: i64,
    pub(crate) loss_count: i64,
    pub(crate) sum: f64,
    pub(crate) sum_sq: f64,
    pub(crate) min: f64,
    pub(crate) max: f64,
    pub(crate) first_val: f64,
    pub(crate) first_ts: i64,
    pub(crate) last_val: f64,
    pub(crate) last_ts: i64,
    pub(crate) digest: Option<TDigest>,
    pub(crate) tags_hash: String,
    pub(crate) tags_json: String,
}

impl RollupBucket {
    pub(crate) fn new(compression: f64, include_digest: bool) -> Self {
        Self {
            count: 0,
            loss_count: 0,
            sum: 0.0,
            sum_sq: 0.0,
            min: 0.0,
            max: 0.0,
            first_val: 0.0,
            first_ts: 0,
            last_val: 0.0,
            last_ts: 0,
            digest: include_digest.then(|| TDigest::new(compression)),
            tags_hash: String::new(),
            tags_json: "{}".to_string(),
        }
    }

    pub(crate) fn from_stored_row(r: &StoredRollupRow) -> Self {
        Self {
            count: r.count,
            loss_count: r.loss_count,
            sum: r.sum,
            sum_sq: r.sum_sq,
            min: r.min,
            max: r.max,
            first_val: r.first_val,
            first_ts: r.first_ts,
            last_val: r.last_val,
            last_ts: r.last_ts,
            digest: r.digest.clone(),
            tags_hash: r.tags_hash.clone(),
            tags_json: r.tags_json.clone(),
        }
    }

    pub(crate) fn into_stored_row(self, entity_id: String, bucket_nano: i64) -> StoredRollupRow {
        StoredRollupRow {
            entity_id,
            tags_hash: self.tags_hash,
            tags_json: self.tags_json,
            bucket_nano,
            count: self.count,
            loss_count: self.loss_count,
            sum: self.sum,
            sum_sq: self.sum_sq,
            min: self.min,
            max: self.max,
            first_val: self.first_val,
            first_ts: self.first_ts,
            last_val: self.last_val,
            last_ts: self.last_ts,
            digest: self.digest,
        }
    }

    pub(crate) fn add_metric_point(&mut self, metric_name: &str, value: f64, ts_nano: i64) {
        if metric_name != SQLITE_MERGED_PING_LATENCY_METRIC {
            if self.count == 0 {
                self.min = value;
                self.max = value;
                self.first_val = value;
                self.first_ts = ts_nano;
                self.last_val = value;
                self.last_ts = ts_nano;
            } else {
                if value < self.min {
                    self.min = value;
                }
                if value > self.max {
                    self.max = value;
                }
                if ts_nano < self.first_ts {
                    self.first_val = value;
                    self.first_ts = ts_nano;
                }
                if ts_nano > self.last_ts {
                    self.last_val = value;
                    self.last_ts = ts_nano;
                }
            }
            self.count += 1;
            self.sum += value;
            self.sum_sq += value * value;
            if let Some(ref mut d) = self.digest {
                d.add(value, 1.0);
            }
            return;
        }

        let valid_before = self.count - self.loss_count;
        if self.count == 0 || ts_nano < self.first_ts {
            self.first_val = value;
            self.first_ts = ts_nano;
        }
        if self.count == 0 || ts_nano > self.last_ts {
            self.last_val = value;
            self.last_ts = ts_nano;
        }
        self.count += 1;
        if value < 0.0 {
            self.loss_count += 1;
            return;
        }
        if valid_before == 0 {
            self.min = value;
            self.max = value;
        } else {
            if value < self.min {
                self.min = value;
            }
            if value > self.max {
                self.max = value;
            }
        }
        self.sum += value;
        self.sum_sq += value * value;
        if let Some(ref mut d) = self.digest {
            d.add(value, 1.0);
        }
    }

    pub(crate) fn merge_stored(&mut self, other: &mut RollupBucket) {
        if other.count == 0 {
            return;
        }
        let b_valid = self.count - self.loss_count;
        let o_valid = other.count - other.loss_count;
        if b_valid == 0 && o_valid > 0 {
            self.min = other.min;
            self.max = other.max;
        } else if o_valid > 0 {
            if other.min < self.min {
                self.min = other.min;
            }
            if other.max > self.max {
                self.max = other.max;
            }
        }
        if self.count == 0 {
            self.first_val = other.first_val;
            self.first_ts = other.first_ts;
            self.last_val = other.last_val;
            self.last_ts = other.last_ts;
        } else {
            if other.first_ts < self.first_ts {
                self.first_val = other.first_val;
                self.first_ts = other.first_ts;
            }
            if other.last_ts > self.last_ts {
                self.last_val = other.last_val;
                self.last_ts = other.last_ts;
            }
        }
        self.count += other.count;
        self.loss_count += other.loss_count;
        self.sum += other.sum;
        self.sum_sq += other.sum_sq;
        if let Some(ref mut od) = other.digest {
            let d = self
                .digest
                .get_or_insert_with(|| TDigest::new(DEFAULT_TDIGEST_COMPRESSION));
            d.merge(od);
        }
    }

    fn value(&mut self, agg: &Aggregation) -> Option<f64> {
        let valid_count = self.count - self.loss_count;
        match agg {
            Aggregation::Avg => Some(if valid_count == 0 {
                0.0
            } else {
                self.sum / (valid_count as f64)
            }),
            Aggregation::Min => Some(if valid_count == 0 { 0.0 } else { self.min }),
            Aggregation::Max => Some(if valid_count == 0 { 0.0 } else { self.max }),
            Aggregation::Sum => Some(self.sum),
            Aggregation::Count => Some(self.count as f64),
            Aggregation::First => Some(self.first_val),
            Aggregation::Last => Some(self.last_val),
            Aggregation::StdDev => {
                if valid_count == 0 {
                    return Some(0.0);
                }
                let mean = self.sum / (valid_count as f64);
                let var = (self.sum_sq / (valid_count as f64) - mean * mean).max(0.0);
                Some(var.sqrt())
            }
            Aggregation::Rate | Aggregation::PingLossRate => None,
            Aggregation::PingLossAvg => Some(if self.count == 0 {
                0.0
            } else {
                (self.loss_count as f64) / (self.count as f64)
            }),
            Aggregation::PingLossSum => Some(self.loss_count as f64),
            Aggregation::PingLossMin => {
                Some(if self.count > 0 && self.loss_count == self.count {
                    1.0
                } else {
                    0.0
                })
            }
            Aggregation::PingLossMax => Some(if self.loss_count > 0 { 1.0 } else { 0.0 }),
            Aggregation::PingLossFirst => {
                Some(if self.count > 0 && self.first_val < 0.0 {
                    1.0
                } else {
                    0.0
                })
            }
            Aggregation::PingLossLast => {
                Some(if self.count > 0 && self.last_val < 0.0 {
                    1.0
                } else {
                    0.0
                })
            }
            Aggregation::PingLossStdDev => {
                if self.count == 0 {
                    return Some(0.0);
                }
                let p = (self.loss_count as f64) / (self.count as f64);
                Some((p * (1.0 - p)).max(0.0).sqrt())
            }
            Aggregation::PingLossPercentile(_) => {
                let frac = agg.ping_loss_percentile_fraction()?;
                Some(ping_loss_percentile(self.count, self.loss_count, frac))
            }
            Aggregation::Percentile(_) => {
                let frac = agg.percentile_fraction()?;
                match self.digest.as_mut() {
                    Some(d) if d.count() > 0.0 => Some(d.quantile(frac)),
                    _ => Some(0.0),
                }
            }
        }
    }

    fn to_record(&mut self, bucket_nano: i64, created_at: i64) -> RollupRecord {
        let digest = self
            .digest
            .as_mut()
            .filter(|d| d.count() > 0.0)
            .map(|d| d.encode())
            .unwrap_or_default();
        RollupRecord {
            bucket_nano,
            count: self.count,
            loss_count: self.loss_count,
            sum_bits: self.sum.to_bits(),
            sum_sq_bits: self.sum_sq.to_bits(),
            min_bits: self.min.to_bits(),
            max_bits: self.max.to_bits(),
            first_bits: self.first_val.to_bits(),
            first_ts: self.first_ts,
            last_bits: self.last_val.to_bits(),
            last_ts: self.last_ts,
            digest,
            created_at,
        }
    }

    fn from_record(rec: &RollupRecord, tags_hash: String, tags_json: String, need_digest: bool) -> Result<Self, String> {
        let digest = if need_digest && !rec.digest.is_empty() {
            Some(TDigest::decode(&rec.digest)?)
        } else {
            None
        };
        Ok(Self {
            count: rec.count,
            loss_count: rec.loss_count,
            sum: f64::from_bits(rec.sum_bits),
            sum_sq: f64::from_bits(rec.sum_sq_bits),
            min: f64::from_bits(rec.min_bits),
            max: f64::from_bits(rec.max_bits),
            first_val: f64::from_bits(rec.first_bits),
            first_ts: rec.first_ts,
            last_val: f64::from_bits(rec.last_bits),
            last_ts: rec.last_ts,
            digest,
            tags_hash,
            tags_json,
        })
    }
}

fn ping_loss_percentile(total: i64, loss: i64, frac: f64) -> f64 {
    if total <= 0 || loss <= 0 {
        return 0.0;
    }
    if loss >= total {
        return 1.0;
    }
    let pos = frac * ((total - 1) as f64);
    let lower = pos.floor() as i64;
    let upper = pos.ceil() as i64;
    let zeros = total - loss;
    let lv = if lower >= zeros { 1.0 } else { 0.0 };
    let uv = if upper >= zeros { 1.0 } else { 0.0 };
    if lower == upper {
        lv
    } else {
        lv + (uv - lv) * (pos - lower as f64)
    }
}

enum StoreBackend {
    Sqlite {
        path: Option<PathBuf>,
        conn: Mutex<Connection>,
    },
    External(ExternalPool),
}

pub struct MetricStore {
    cfg: Config,
    tables: TableNames,
    backend: StoreBackend,
    defs_cache: RwLock<Option<HashMap<String, Definition>>>,
    maintenance_mu: tokio::sync::RwLock<()>,
    closed: RwLock<bool>,
}

impl MetricStore {
    pub async fn open(cfg: Config) -> Result<Arc<Self>, String> {
        let mut cfg = cfg;
        if cfg.table_prefix.is_empty() {
            cfg.table_prefix = "metric_".to_string();
        }
        cfg.validate()?;
        let tables = TableNames::new(&cfg.table_prefix);

        let backend = match cfg.driver {
            Driver::SQLite => {
                let (conn, file_path) = open_sqlite_v9(&cfg, &tables)?;
                StoreBackend::Sqlite {
                    path: file_path,
                    conn: Mutex::new(conn),
                }
            }
            Driver::MySQL | Driver::PostgreSQL => {
                let pool = ExternalPool::open(&cfg, &tables).await?;
                StoreBackend::External(pool)
            }
        };

        Ok(Arc::new(Self {
            cfg,
            tables,
            backend,
            defs_cache: RwLock::new(None),
            maintenance_mu: tokio::sync::RwLock::new(()),
            closed: RwLock::new(false),
        }))
    }

    pub fn driver(&self) -> Driver {
        self.cfg.driver
    }

    pub fn maintenance_action(&self) -> MaintenanceAction {
        self.cfg.driver.maintenance_action()
    }

    pub fn is_virtual_metric(&self, name: &str) -> bool {
        self.cfg.driver == Driver::SQLite && name == SQLITE_VIRTUAL_PING_LOSS_METRIC
    }

    pub fn rollup_policy(&self) -> &RollupPolicy {
        &self.cfg.rollup_policy
    }

    fn ensure_open(&self) -> Result<(), String> {
        if *self.closed.read().unwrap() {
            return Err("metric store is closed".to_string());
        }
        Ok(())
    }

    pub async fn close(&self) -> Result<(), String> {
        {
            let mut g = self.closed.write().unwrap();
            if *g {
                return Ok(());
            }
            *g = true;
        }
        if let StoreBackend::External(ref pool) = self.backend {
            pool.close().await;
        }
        Ok(())
    }

    pub async fn ping(&self) -> Result<(), String> {
        self.ensure_open()?;
        match &self.backend {
            StoreBackend::Sqlite { conn, .. } => {
                let c = conn.lock().unwrap();
                c.query_row("SELECT 1", [], |r| r.get::<_, i64>(0))
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            }
            StoreBackend::External(pool) => pool.ping().await,
        }
    }

    fn invalidate_defs(&self) {
        *self.defs_cache.write().unwrap() = None;
    }

    async fn load_defs_cached(&self) -> Result<HashMap<String, Definition>, String> {
        {
            let g = self.defs_cache.read().unwrap();
            if let Some(ref map) = *g {
                return Ok(map.clone());
            }
        }
        let list = match &self.backend {
            StoreBackend::Sqlite { conn, .. } => {
                let c = conn.lock().unwrap();
                list_metrics_sqlite(&c, &self.tables)?
            }
            StoreBackend::External(pool) => pool.list_metrics(&self.tables).await?,
        };
        let mut map = HashMap::with_capacity(list.len());
        for d in list {
            map.insert(d.name.clone(), d);
        }
        *self.defs_cache.write().unwrap() = Some(map.clone());
        Ok(map)
    }

    pub async fn list_metrics(&self) -> Result<Vec<Definition>, String> {
        self.ensure_open()?;
        let map = self.load_defs_cached().await?;
        let mut list: Vec<Definition> = map.into_values().collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(list)
    }

    pub async fn get_metric(&self, name: &str) -> Result<Option<Definition>, String> {
        self.ensure_open()?;
        let map = self.load_defs_cached().await?;
        Ok(map.get(name).cloned())
    }

    pub async fn upsert_metric(&self, def: Definition) -> Result<(), String> {
        self.ensure_open()?;
        def.validate()?;
        let now_nano = dt_to_nano(Utc::now());
        match &self.backend {
            StoreBackend::Sqlite { conn, .. } => {
                let c = conn.lock().unwrap();
                let meta = encode_string_map(&def.metadata);
                c.execute(
                    &format!(
                        "INSERT INTO {} (name, type, unit, description, retention_days, metadata, created_at, updated_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                         ON CONFLICT(name) DO UPDATE SET
                            type = excluded.type, unit = excluded.unit, description = excluded.description,
                            retention_days = excluded.retention_days, metadata = excluded.metadata, updated_at = excluded.updated_at",
                        self.tables.definitions
                    ),
                    params![
                        def.name,
                        def.r#type.as_str(),
                        def.unit,
                        def.description,
                        def.retention_days,
                        meta,
                        now_nano,
                        now_nano
                    ],
                )
                .map_err(|e| e.to_string())?;
            }
            StoreBackend::External(pool) => {
                pool.upsert_metric(&self.tables, &def, now_nano).await?;
            }
        }
        self.invalidate_defs();
        if def.retention_days == 0 {
            let _ = self
                .delete_series(&Query {
                    metric_name: def.name,
                    ..Default::default()
                })
                .await?;
        }
        Ok(())
    }

    pub async fn set_metric_retention(&self, name: &str, retention_days: i32) -> Result<Definition, String> {
        if retention_days < 0 {
            return Err("retention_days cannot be negative".to_string());
        }
        let mut def = self
            .get_metric(name)
            .await?
            .ok_or_else(|| format!("metric {name:?} not found"))?;
        def.retention_days = retention_days;
        def.updated_at = Utc::now();
        self.upsert_metric(def.clone()).await?;
        Ok(def)
    }

    pub async fn write_batch(&self, points: &[Point]) -> Result<(), String> {
        self.ensure_open()?;
        if points.is_empty() {
            return Ok(());
        }
        let defs = self.load_defs_cached().await?;
        let mut filtered: Vec<Point> = Vec::with_capacity(points.len());
        for pt in points {
            pt.validate()?;
            if self.is_virtual_metric(&pt.metric_name) {
                continue;
            }
            let Some(def) = defs.get(&pt.metric_name) else {
                return Err(format!("metric {:?} not found", pt.metric_name));
            };
            if def.retention_days == 0 {
                continue;
            }
            filtered.push(pt.clone());
        }
        if filtered.is_empty() {
            return Ok(());
        }
        let now_nano = dt_to_nano(Utc::now());
        match &self.backend {
            StoreBackend::Sqlite { conn, .. } => {
                let mut c = conn.lock().unwrap();
                let tx = c.transaction().map_err(|e| e.to_string())?;
                write_batch_sqlite_tx(&tx, &self.tables, &filtered, now_nano)?;
                tx.commit().map_err(|e| e.to_string())
            }
            StoreBackend::External(pool) => pool.write_batch(&self.tables, &filtered, now_nano).await,
        }
    }

    pub async fn query(&self, q: &Query) -> Result<Vec<Point>, String> {
        self.ensure_open()?;
        if self.is_virtual_metric(&q.metric_name) {
            let mut phys = q.clone();
            phys.metric_name = SQLITE_MERGED_PING_LATENCY_METRIC.to_string();
            let mut pts = self.query_physical(&phys).await?;
            for pt in &mut pts {
                pt.metric_name = SQLITE_VIRTUAL_PING_LOSS_METRIC.to_string();
                pt.value = if pt.value < 0.0 { 1.0 } else { 0.0 };
            }
            return Ok(pts);
        }
        self.query_physical(q).await
    }

    async fn query_physical(&self, q: &Query) -> Result<Vec<Point>, String> {
        match &self.backend {
            StoreBackend::Sqlite { conn, .. } => {
                let c = conn.lock().unwrap();
                query_sqlite_v9(&c, &self.tables, q)
            }
            StoreBackend::External(pool) => pool.query_points(&self.tables, q).await,
        }
    }

    pub async fn latest_before(
        &self,
        metric_name: &str,
        entity_id: &str,
        before: DateTime<Utc>,
    ) -> Result<Option<Point>, String> {
        self.ensure_open()?;
        let before_nano = dt_to_nano(before);
        // Check raw points before boundary
        let virtual_loss = self.is_virtual_metric(metric_name);
        let query_metric = if virtual_loss {
            SQLITE_MERGED_PING_LATENCY_METRIC
        } else {
            metric_name
        };

        let raw_q = Query {
            metric_name: query_metric.to_string(),
            entity_id: entity_id.to_string(),
            start: DateTime::UNIX_EPOCH,
            end: nano_to_dt(before_nano.saturating_sub(1)),
            tags: BTreeMap::new(),
            order: Order::Desc,
            limit: 1,
            offset: 0,
        };
        let mut best: Option<Point> = self.query(&raw_q).await?.into_iter().next();

        if let Some(ref pt) = best {
            let raw_cutoff = self.cfg.rollup_policy.raw_cutoff(before);
            if raw_cutoff.map(|c| pt.timestamp >= c).unwrap_or(true) {
                let mut out = pt.clone();
                if virtual_loss {
                    out.metric_name = SQLITE_VIRTUAL_PING_LOSS_METRIC.to_string();
                    out.value = if out.value < 0.0 { 1.0 } else { 0.0 };
                }
                return Ok(Some(out));
            }
        }

        // Check rollups via reverse single-match scan (never loading full history into memory)
        for tier in &self.cfg.rollup_policy.tiers {
            let res_nano = tier.interval.as_nanos() as i64;
            let candidate = match &self.backend {
                StoreBackend::Sqlite { conn, .. } => {
                    let c = conn.lock().unwrap();
                    latest_sqlite_v9_rollup_before(
                        &c,
                        &self.tables,
                        query_metric,
                        entity_id,
                        res_nano,
                        before_nano,
                    )?
                }
                StoreBackend::External(pool) => {
                    pool.latest_rollup_before(
                        &self.tables,
                        query_metric,
                        entity_id,
                        res_nano,
                        before_nano,
                    )
                    .await?
                }
            };
            if let Some(cand) = candidate {
                if best
                    .as_ref()
                    .map(|b| cand.timestamp > b.timestamp)
                    .unwrap_or(true)
                {
                    best = Some(cand);
                }
            }
        }
        if virtual_loss {
            if let Some(ref mut pt) = best {
                pt.metric_name = SQLITE_VIRTUAL_PING_LOSS_METRIC.to_string();
                pt.value = if pt.value < 0.0 { 1.0 } else { 0.0 };
            }
        }
        Ok(best)
    }

    pub fn compatible_series_interval(
        &self,
        start: DateTime<Utc>,
        now: DateTime<Utc>,
        interval: Duration,
    ) -> Duration {
        compatible_series_interval(&self.cfg.rollup_policy, start, now, interval)
    }

    pub async fn compatible_series_interval_for_metric(
        &self,
        metric_name: &str,
        start: DateTime<Utc>,
        now: DateTime<Utc>,
        interval: Duration,
    ) -> Duration {
        let policy = self.rollup_policy_for_metric(metric_name).await;
        compatible_series_interval(&policy, start, now, interval)
    }

    async fn rollup_policy_for_metric(&self, metric_name: &str) -> RollupPolicy {
        let policy = self.cfg.rollup_policy.clone();
        if !policy.enabled() {
            return policy;
        }
        let phys = if self.is_virtual_metric(metric_name) {
            SQLITE_MERGED_PING_LATENCY_METRIC
        } else {
            metric_name
        };
        if let Ok(Some(def)) = self.get_metric(phys).await {
            if def.retention_days > 0 {
                return policy.with_metric_retention(Duration::from_secs(
                    (def.retention_days as u64) * 86400,
                ));
            }
        }
        policy
    }

    pub async fn series(
        &self,
        query: &AggregateQuery,
        now: DateTime<Utc>,
    ) -> Result<Vec<AggregatePoint>, String> {
        self.ensure_open()?;
        query.validate()?;
        let virtual_loss = self.is_virtual_metric(&query.query.metric_name);
        let mut phys_q = query.clone();
        if virtual_loss {
            phys_q.query.metric_name = SQLITE_MERGED_PING_LATENCY_METRIC.to_string();
            phys_q.aggregation = phys_q.aggregation.to_ping_loss_physical();
        }
        let mut pts = self.series_physical(&phys_q, now).await?;
        if virtual_loss {
            for p in &mut pts {
                p.metric_name = SQLITE_VIRTUAL_PING_LOSS_METRIC.to_string();
            }
        }
        Ok(pts)
    }

    pub async fn series_batch(
        &self,
        queries: &[AggregateQuery],
        now: DateTime<Utc>,
    ) -> Result<Vec<Vec<AggregatePoint>>, String> {
        let mut out = Vec::with_capacity(queries.len());
        for q in queries {
            out.push(self.series(q, now).await?);
        }
        Ok(out)
    }

    pub async fn dashboard_series_batch(
        &self,
        queries: &[AggregateQuery],
        now: DateTime<Utc>,
    ) -> Result<Vec<Vec<AggregatePoint>>, String> {
        self.series_batch(queries, now).await
    }

    pub async fn ping_series_summary(
        &self,
        query: &AggregateQuery,
        now: DateTime<Utc>,
    ) -> Result<SeriesSummary, String> {
        let mut q = query.clone();
        let mut summary = SeriesSummary::default();
        for (agg, slot) in [
            (Aggregation::Avg, &mut summary.avg),
            (Aggregation::Min, &mut summary.min),
            (Aggregation::Max, &mut summary.max),
            (Aggregation::Last, &mut summary.last),
            (Aggregation::Percentile("p50".into()), &mut summary.p50),
            (Aggregation::Percentile("p99".into()), &mut summary.p99),
            (Aggregation::StdDev, &mut summary.stddev),
        ] {
            q.aggregation = agg;
            *slot = self.series(&q, now).await?;
        }
        q.query.metric_name = SQLITE_VIRTUAL_PING_LOSS_METRIC.to_string();
        q.aggregation = Aggregation::Avg;
        summary.loss = self.series(&q, now).await.unwrap_or_default();
        Ok(summary)
    }

    pub async fn ping_task_distributions(
        &self,
        entity_id: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<HashMap<String, PingDistribution>, String> {
        self.ensure_open()?;
        let start = start.with_timezone(&Utc);
        let end = end.with_timezone(&Utc);
        let now = now.with_timezone(&Utc);
        let span = (end - start)
            .to_std()
            .ok()
            .filter(|d| !d.is_zero())
            .unwrap_or_else(|| Duration::from_secs(1));
        let interval = self
            .compatible_series_interval_for_metric(SQLITE_MERGED_PING_LATENCY_METRIC, start, now, span)
            .await;
        let interval = if interval.is_zero() {
            Duration::from_secs(1)
        } else {
            interval
        };
        let probe = AggregateQuery {
            query: Query {
                metric_name: SQLITE_MERGED_PING_LATENCY_METRIC.to_string(),
                entity_id: entity_id.to_string(),
                start,
                end,
                tags: BTreeMap::new(),
                order: Order::Asc,
                limit: 0,
                offset: 0,
            },
            interval,
            aggregation: Aggregation::Percentile("p50".to_string()),
            preserve_series: true,
            omit_tags: false,
            bucket_limit: 0,
            bucket_offset: 0,
        };
        if self.series_physical_uses_only_raw(&probe, now).await? {
            let pts = self.query_physical(&probe.query).await?;
            let mut grouped: HashMap<String, Vec<f64>> = HashMap::new();
            for pt in pts {
                if pt.value < 0.0 || !pt.value.is_finite() {
                    continue;
                }
                if let Some(tid) = pt
                    .tags
                    .get("task_id")
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                {
                    grouped.entry(tid.to_string()).or_default().push(pt.value);
                }
            }
            let mut out = HashMap::with_capacity(grouped.len());
            for (tid, values) in grouped {
                out.insert(tid, ping_distribution_from_values(&values));
            }
            return Ok(out);
        }

        let groups = self.collect_series_physical_groups(&probe, now, true).await?;
        let mut merged: HashMap<String, RollupBucket> = HashMap::new();
        for mut bucket in groups.into_values() {
            if bucket.count <= 0 {
                continue;
            }
            let tags = decode_string_map(&bucket.tags_json).unwrap_or_default();
            let Some(tid) = tags
                .get("task_id")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let target = merged
                .entry(tid.to_string())
                .or_insert_with(|| RollupBucket::new(DEFAULT_TDIGEST_COMPRESSION, true));
            target.merge_stored(&mut bucket);
        }
        let mut out = HashMap::with_capacity(merged.len());
        for (tid, mut bucket) in merged {
            if bucket.count - bucket.loss_count <= 0 {
                continue;
            }
            let has_digest = bucket.digest.as_ref().map(|d| d.count() > 0.0).unwrap_or(false);
            if !has_digest {
                continue;
            }
            let (Some(p50), Some(p99), Some(stddev)) = (
                bucket.value(&Aggregation::Percentile("p50".to_string())),
                bucket.value(&Aggregation::Percentile("p99".to_string())),
                bucket.value(&Aggregation::StdDev),
            ) else {
                continue;
            };
            out.insert(
                tid,
                PingDistribution {
                    p50,
                    p99,
                    stddev,
                    ok: true,
                },
            );
        }
        Ok(out)
    }

    async fn series_physical_uses_only_raw(
        &self,
        query: &AggregateQuery,
        now: DateTime<Utc>,
    ) -> Result<bool, String> {
        let policy = self.rollup_policy_for_metric(&query.query.metric_name).await;
        if !policy.enabled()
            || matches!(query.aggregation, Aggregation::Rate | Aggregation::PingLossRate)
            || !policy.tiers.iter().any(|t| {
                query.interval >= t.interval && query.interval.as_nanos() % t.interval.as_nanos() == 0
            })
        {
            return Ok(true);
        }
        let Some(raw_cutoff) = policy.raw_cutoff(now) else {
            return Ok(true);
        };
        if query.query.start >= raw_cutoff {
            return Ok(true);
        }
        if let Some(wm) = self.get_watermark(&query.query.metric_name).await? {
            let wm_dt = nano_to_dt(wm);
            let b = if wm_dt < raw_cutoff { wm_dt } else { raw_cutoff };
            if query.query.start >= b {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn series_physical(
        &self,
        query: &AggregateQuery,
        now: DateTime<Utc>,
    ) -> Result<Vec<AggregatePoint>, String> {
        if self.series_physical_uses_only_raw(query, now).await? {
            return self.aggregate_raw(query).await;
        }
        let need_digest = query.aggregation.is_percentile();
        let groups = self
            .collect_series_physical_groups(query, now, need_digest)
            .await?;
        self.groups_to_points(groups, query)
    }

    async fn collect_series_physical_groups(
        &self,
        query: &AggregateQuery,
        now: DateTime<Utc>,
        need_digest: bool,
    ) -> Result<BTreeMap<RollupKey, RollupBucket>, String> {
        let policy = self.rollup_policy_for_metric(&query.query.metric_name).await;
        let interval_nano = query.interval.as_nanos() as i64;
        let start_nano = dt_to_nano(query.query.start);
        let end_nano = dt_to_nano(query.query.end);
        let Some(raw_cutoff) = policy.raw_cutoff(now) else {
            return Ok(BTreeMap::new());
        };
        let watermark = self.get_watermark(&query.query.metric_name).await?;
        let (raw_boundary, has_watermark) = match watermark {
            Some(wm) => {
                let wm_dt = nano_to_dt(wm);
                let b = if wm_dt < raw_cutoff { wm_dt } else { raw_cutoff };
                (b, true)
            }
            None => (raw_cutoff, false),
        };

        let comp = policy.compression();
        let mut groups: BTreeMap<RollupKey, RollupBucket> = BTreeMap::new();
        let mut covered: HashMap<String, Vec<(i64, i64)>> = HashMap::new();
        let mut young_boundary = dt_to_nano(raw_boundary);

        for (idx, tier) in policy.tiers.iter().enumerate() {
            let ret_dur = chrono::Duration::from_std(tier.retention).unwrap_or_default();
            let align_iv = if idx + 1 < policy.tiers.len() {
                policy.tiers[idx + 1].interval
            } else {
                tier.interval
            };
            let lower = dt_to_nano(align_rollup_retention_cutoff(now - ret_dur, align_iv));
            let res_nano = tier.interval.as_nanos() as i64;
            if query.interval < tier.interval || query.interval.as_nanos() % tier.interval.as_nanos() != 0 {
                young_boundary = lower;
                continue;
            }
            let scan_lower = start_nano.max(lower);
            let mut scan_upper = end_nano.saturating_sub(res_nano).saturating_add(1);
            if young_boundary.saturating_sub(1) < scan_upper {
                scan_upper = young_boundary.saturating_sub(1);
            }
            if scan_upper >= scan_lower {
                let rows = self
                    .scan_rollups_between(
                        &query.query.metric_name,
                        &query.query.entity_id,
                        &query.query.tags,
                        res_nano,
                        scan_lower,
                        scan_upper,
                        need_digest,
                    )
                    .await?;
                for r in rows {
                    let bkt = floor_div_nano(r.bucket_nano, interval_nano);
                    let key = if query.preserve_series {
                        RollupKey {
                            bucket: bkt,
                            entity_id: r.entity_id.clone(),
                            tags_hash: r.tags_hash.clone(),
                        }
                    } else {
                        RollupKey {
                            bucket: bkt,
                            entity_id: String::new(),
                            tags_hash: String::new(),
                        }
                    };
                    if !has_watermark {
                        covered
                            .entry(format!("{}\0{}", r.entity_id, r.tags_hash))
                            .or_default()
                            .push((r.bucket_nano, r.bucket_nano.saturating_add(res_nano)));
                    }
                    let mut src = RollupBucket {
                        count: r.count,
                        loss_count: r.loss_count,
                        sum: r.sum,
                        sum_sq: r.sum_sq,
                        min: r.min,
                        max: r.max,
                        first_val: r.first_val,
                        first_ts: r.first_ts,
                        last_val: r.last_val,
                        last_ts: r.last_ts,
                        digest: r.digest,
                        tags_hash: r.tags_hash.clone(),
                        tags_json: r.tags_json.clone(),
                    };
                    let entry = groups.entry(key).or_insert_with(|| {
                        let mut b = RollupBucket::new(comp, need_digest);
                        b.tags_hash = r.tags_hash;
                        b.tags_json = r.tags_json;
                        b
                    });
                    entry.merge_stored(&mut src);
                }
            }
            young_boundary = lower;
        }

        // Fold raw tail
        let raw_start = if !has_watermark || dt_to_nano(raw_boundary) < start_nano {
            start_nano
        } else {
            dt_to_nano(raw_boundary)
        };
        if raw_start <= end_nano {
            let mut raw_q = query.query.clone();
            raw_q.start = nano_to_dt(raw_start);
            raw_q.limit = 0;
            raw_q.offset = 0;
            let pts = self.query_physical(&raw_q).await?;
            for pt in pts {
                let (th, tj) = tags_fingerprint(&pt.tags);
                let ts = dt_to_nano(pt.timestamp);
                if !has_watermark && !covered.is_empty() {
                    let ident = format!("{}\0{th}", pt.entity_id);
                    if let Some(spans) = covered.get(&ident) {
                        if spans.iter().any(|&(s, e)| ts >= s && ts < e) {
                            continue;
                        }
                    }
                }
                let bkt = floor_div_nano(ts, interval_nano);
                let key = if query.preserve_series {
                    RollupKey {
                        bucket: bkt,
                        entity_id: pt.entity_id.clone(),
                        tags_hash: th.clone(),
                    }
                } else {
                    RollupKey {
                        bucket: bkt,
                        entity_id: String::new(),
                        tags_hash: String::new(),
                    }
                };
                let entry = groups.entry(key).or_insert_with(|| {
                    let mut b = RollupBucket::new(comp, need_digest);
                    b.tags_hash = th;
                    b.tags_json = tj;
                    b
                });
                entry.add_metric_point(&pt.metric_name, pt.value, ts);
            }
        }

        Ok(groups)
    }

    async fn aggregate_raw(&self, query: &AggregateQuery) -> Result<Vec<AggregatePoint>, String> {
        let mut raw_q = query.query.clone();
        raw_q.limit = 0;
        raw_q.offset = 0;
        raw_q.order = Order::Asc;
        let pts = self.query_physical(&raw_q).await?;
        let interval_nano = query.interval.as_nanos() as i64;

        // Exact raw grouping (preserves exact percentiles and Rate)
        if matches!(query.aggregation, Aggregation::Rate | Aggregation::PingLossRate)
            || query.aggregation.is_percentile()
        {
            let mut grouped: BTreeMap<RollupKey, Vec<Point>> = BTreeMap::new();
            let mut tags_map: HashMap<(String, String), BTreeMap<String, String>> = HashMap::new();
            for pt in pts {
                let (th, _) = tags_fingerprint(&pt.tags);
                let bkt = floor_div_nano(dt_to_nano(pt.timestamp), interval_nano);
                let key = if query.preserve_series {
                    tags_map
                        .entry((pt.entity_id.clone(), th.clone()))
                        .or_insert_with(|| pt.tags.clone());
                    RollupKey {
                        bucket: bkt,
                        entity_id: pt.entity_id.clone(),
                        tags_hash: th,
                    }
                } else {
                    RollupKey {
                        bucket: bkt,
                        entity_id: String::new(),
                        tags_hash: String::new(),
                    }
                };
                grouped.entry(key).or_default().push(pt);
            }
            let mut out = Vec::with_capacity(grouped.len());
            for (key, mut group) in grouped {
                group.sort_by_key(|p| dt_to_nano(p.timestamp));
                let val = compute_exact_raw_agg(&group, &query.aggregation);
                let tags = if query.omit_tags {
                    BTreeMap::new()
                } else if query.preserve_series {
                    tags_map
                        .get(&(key.entity_id.clone(), key.tags_hash.clone()))
                        .cloned()
                        .unwrap_or_default()
                } else {
                    query.query.tags.clone()
                };
                out.push(AggregatePoint {
                    metric_name: query.query.metric_name.clone(),
                    entity_id: if query.preserve_series {
                        key.entity_id
                    } else {
                        query.query.entity_id.clone()
                    },
                    bucket: nano_to_dt(key.bucket),
                    value: val,
                    count: group.len(),
                    tags,
                });
            }
            return Ok(page_buckets(out, query.bucket_limit, query.bucket_offset));
        }

        let mut groups: BTreeMap<RollupKey, RollupBucket> = BTreeMap::new();
        for pt in pts {
            let (th, tj) = tags_fingerprint(&pt.tags);
            let ts = dt_to_nano(pt.timestamp);
            let bkt = floor_div_nano(ts, interval_nano);
            let key = if query.preserve_series {
                RollupKey {
                    bucket: bkt,
                    entity_id: pt.entity_id.clone(),
                    tags_hash: th.clone(),
                }
            } else {
                RollupKey {
                    bucket: bkt,
                    entity_id: String::new(),
                    tags_hash: String::new(),
                }
            };
            let entry = groups.entry(key).or_insert_with(|| {
                let mut b = RollupBucket::new(DEFAULT_TDIGEST_COMPRESSION, false);
                b.tags_hash = th;
                b.tags_json = tj;
                b
            });
            entry.add_metric_point(&pt.metric_name, pt.value, ts);
        }
        self.groups_to_points(groups, query)
    }

    fn groups_to_points(
        &self,
        groups: BTreeMap<RollupKey, RollupBucket>,
        query: &AggregateQuery,
    ) -> Result<Vec<AggregatePoint>, String> {
        let mut out = Vec::with_capacity(groups.len());
        for (key, mut b) in groups {
            let val = b.value(&query.aggregation).ok_or_else(|| {
                format!(
                    "aggregation {:?} not supported over rollups",
                    query.aggregation
                )
            })?;
            let tags = if query.omit_tags {
                BTreeMap::new()
            } else if query.preserve_series {
                decode_string_map(&b.tags_json).unwrap_or_default()
            } else {
                query.query.tags.clone()
            };
            out.push(AggregatePoint {
                metric_name: query.query.metric_name.clone(),
                entity_id: if query.preserve_series {
                    key.entity_id
                } else {
                    query.query.entity_id.clone()
                },
                bucket: nano_to_dt(key.bucket),
                value: val,
                count: b.count.max(0) as usize,
                tags,
            });
        }
        Ok(page_buckets(out, query.bucket_limit, query.bucket_offset))
    }

    async fn scan_rollups_between(
        &self,
        metric_name: &str,
        entity_id: &str,
        tags: &BTreeMap<String, String>,
        res_nano: i64,
        lower: i64,
        upper: i64,
        need_digest: bool,
    ) -> Result<Vec<StoredRollupRow>, String> {
        if upper < lower {
            return Ok(Vec::new());
        }
        match &self.backend {
            StoreBackend::Sqlite { conn, .. } => {
                let c = conn.lock().unwrap();
                query_sqlite_v9_rollups(
                    &c,
                    &self.tables,
                    metric_name,
                    entity_id,
                    tags,
                    res_nano,
                    lower,
                    upper,
                    need_digest,
                )
            }
            StoreBackend::External(pool) => {
                pool.scan_rollups(
                    &self.tables,
                    metric_name,
                    entity_id,
                    tags,
                    res_nano,
                    lower,
                    upper,
                    need_digest,
                )
                .await
            }
        }
    }

    async fn get_watermark(&self, metric_name: &str) -> Result<Option<i64>, String> {
        match &self.backend {
            StoreBackend::Sqlite { conn, .. } => {
                let c = conn.lock().unwrap();
                c.query_row(
                    &format!(
                        "SELECT watermark_nano FROM {} WHERE metric_name = ?1",
                        self.tables.watermarks
                    ),
                    params![metric_name],
                    |r| r.get::<_, i64>(0),
                )
                .optional()
                .map_err(|e| e.to_string())
            }
            StoreBackend::External(pool) => pool.get_watermark(&self.tables, metric_name).await,
        }
    }

    pub async fn compact_metric(
        &self,
        metric_name: &str,
        now: DateTime<Utc>,
    ) -> Result<usize, String> {
        self.ensure_open()?;
        if self.is_virtual_metric(metric_name) {
            return Ok(0);
        }
        let policy = self.rollup_policy_for_metric(metric_name).await;
        if !policy.enabled() {
            return Ok(0);
        }
        let need_digest = !is_builtin_non_quantile_metric(metric_name);
        let comp = policy.compression();
        let now_nano = dt_to_nano(now);
        let finest = policy.tiers[0];
        let finest_nano = finest.interval.as_nanos() as i64;
        let sealed_cutoff_nano = floor_div_nano(now_nano, finest_nano);
        let raw_cutoff_nano = policy.raw_cutoff(now).map(dt_to_nano);

        let mut written = 0usize;

        match &self.backend {
            StoreBackend::Sqlite { conn, .. } => {
                let mut c = conn.lock().unwrap();
                let tx = c.transaction().map_err(|e| e.to_string())?;

                // 1. Seal old hot points (> 5m old) into V6 shared-axis point blocks
                let hot_before = now_nano.saturating_sub(SQLITE_V4_HOT_WINDOW_SECS * 1_000_000_000);
                seal_sqlite_points_tx(&tx, &self.tables, metric_name, hot_before)?;

                // 2. Roll up raw points older than raw_cutoff (or closed finest buckets when raw is kept forever).
                // When raw_retention > 0, scan ALL raw points < raw_cutoff_nano so late-arriving samples
                // older than the previous watermark are rolled up before raw deletion.
                let rollup_upper = raw_cutoff_nano.unwrap_or(sealed_cutoff_nano);
                let prev_wm: Option<i64> = tx
                    .query_row(
                        &format!(
                            "SELECT watermark_nano FROM {} WHERE metric_name = ?1",
                            self.tables.watermarks
                        ),
                        params![metric_name],
                        |r| r.get::<_, i64>(0),
                    )
                    .optional()
                    .map_err(|e| e.to_string())?;

                let scan_lower = if raw_cutoff_nano.is_some() {
                    0
                } else {
                    prev_wm.unwrap_or(0).max(0)
                };
                if rollup_upper > scan_lower {
                    let raw_pts = query_sqlite_v9(
                        &tx,
                        &self.tables,
                        &Query {
                            metric_name: metric_name.to_string(),
                            entity_id: String::new(),
                            start: nano_to_dt(scan_lower),
                            end: nano_to_dt(rollup_upper.saturating_sub(1).max(0)),
                            tags: BTreeMap::new(),
                            order: Order::Asc,
                            limit: 0,
                            offset: 0,
                        },
                    )?;
                    if !raw_pts.is_empty() {
                        let mut buckets: BTreeMap<(String, String, i64), RollupBucket> =
                            BTreeMap::new();
                        for pt in &raw_pts {
                            let (th, tj) = tags_fingerprint(&pt.tags);
                            let ts = dt_to_nano(pt.timestamp);
                            let bkt = floor_div_nano(ts, finest_nano);
                            let entry = buckets
                                .entry((pt.entity_id.clone(), th.clone(), bkt))
                                .or_insert_with(|| {
                                    let mut b = RollupBucket::new(comp, need_digest);
                                    b.tags_hash = th;
                                    b.tags_json = tj;
                                    b
                                });
                            entry.add_metric_point(metric_name, pt.value, ts);
                        }
                        // Build direct 1h ping latency rollup summary before consuming `buckets`
                        // (matches Go `propagatePingClosedHoursTx`).
                        let ping_hour_buckets = if metric_name == SQLITE_MERGED_PING_LATENCY_METRIC
                            && finest_nano > 0
                            && finest_nano < HOUR_NANO
                            && HOUR_NANO % finest_nano == 0
                        {
                            let mut hmap: BTreeMap<(String, String, i64), RollupBucket> =
                                BTreeMap::new();
                            for ((eid, th, bkt), b) in &buckets {
                                let hbkt = floor_div_nano(*bkt, HOUR_NANO);
                                let mut clone_b = b.clone();
                                let entry = hmap
                                    .entry((eid.clone(), th.clone(), hbkt))
                                    .or_insert_with(|| {
                                        let mut nb = RollupBucket::new(comp, false);
                                        nb.tags_hash = b.tags_hash.clone();
                                        nb.tags_json = b.tags_json.clone();
                                        nb
                                    });
                                entry.merge_stored(&mut clone_b);
                            }
                            Some(hmap)
                        } else {
                            None
                        };

                        written += merge_sqlite_rollups_tx(
                            &tx,
                            &self.tables,
                            metric_name,
                            finest_nano,
                            buckets,
                            now_nano,
                            false,
                        )?;
                        if let Some(hmap) = ping_hour_buckets {
                            merge_sqlite_rollups_tx(
                                &tx,
                                &self.tables,
                                metric_name,
                                HOUR_NANO,
                                hmap,
                                now_nano,
                                false,
                            )?;
                        }
                    }

                    // Advance watermark & delete compacted raw points when raw_retention is set
                    if let Some(rc) = raw_cutoff_nano {
                        delete_sqlite_points_before_tx(&tx, &self.tables, metric_name, rc)?;
                        tx.execute(
                            &format!(
                                "INSERT INTO {} (metric_name, watermark_nano, updated_at) VALUES (?1, ?2, ?3)
                                 ON CONFLICT(metric_name) DO UPDATE SET watermark_nano = excluded.watermark_nano, updated_at = excluded.updated_at",
                                self.tables.watermarks
                            ),
                            params![metric_name, rc, now_nano],
                        )
                        .map_err(|e| e.to_string())?;
                    } else {
                        tx.execute(
                            &format!(
                                "INSERT INTO {} (metric_name, watermark_nano, updated_at) VALUES (?1, ?2, ?3)
                                 ON CONFLICT(metric_name) DO UPDATE SET watermark_nano = excluded.watermark_nano, updated_at = excluded.updated_at",
                                self.tables.watermarks
                            ),
                            params![metric_name, rollup_upper, now_nano],
                        )
                        .map_err(|e| e.to_string())?;
                    }
                }

                // 3. Hand off expired rollup tiers down the retention ladder
                for idx in 0..policy.tiers.len().saturating_sub(1) {
                    let fine = policy.tiers[idx];
                    let coarse = policy.tiers[idx + 1];
                    let cutoff = align_rollup_retention_cutoff(
                        now - chrono::Duration::from_std(fine.retention).unwrap_or_default(),
                        coarse.interval,
                    );
                    let upper = dt_to_nano(cutoff);
                    let fine_nano = fine.interval.as_nanos() as i64;
                    let coarse_nano = coarse.interval.as_nanos() as i64;
                    let rows = query_sqlite_v9_rollups(
                        &tx,
                        &self.tables,
                        metric_name,
                        "",
                        &BTreeMap::new(),
                        fine_nano,
                        i64::MIN / 2,
                        upper.saturating_sub(1),
                        need_digest,
                    )?;
                    if !rows.is_empty() {
                        let mut coarse_map: BTreeMap<(String, String, i64), RollupBucket> =
                            BTreeMap::new();
                        for r in rows {
                            let cbkt = floor_div_nano(r.bucket_nano, coarse_nano);
                            let mut src = RollupBucket::from_stored_row(&r);
                            let entry = coarse_map
                                .entry((r.entity_id, r.tags_hash.clone(), cbkt))
                                .or_insert_with(|| {
                                    let mut b = RollupBucket::new(comp, false);
                                    b.tags_hash = r.tags_hash;
                                    b.tags_json = r.tags_json;
                                    b
                                });
                            entry.merge_stored(&mut src);
                        }
                        // Ping keeps a direct 1h summary while finer buckets exist; replace it on
                        // fine->1h handoff so samples are not double-counted (Go rollup_handoff.go).
                        let replace_existing = metric_name == SQLITE_MERGED_PING_LATENCY_METRIC
                            && coarse_nano == HOUR_NANO;
                        written += merge_sqlite_rollups_tx(
                            &tx,
                            &self.tables,
                            metric_name,
                            coarse_nano,
                            coarse_map,
                            now_nano,
                            replace_existing,
                        )?;
                        delete_sqlite_rollups_before_tx(
                            &tx,
                            &self.tables,
                            metric_name,
                            Some(fine_nano),
                            upper,
                        )?;
                    }
                }

                // 4. Expire final tier, direct ping 1h summary (if policy has no 1h tier), and obsolete resolutions
                if let Some(last) = policy.tiers.last() {
                    let cutoff = align_rollup_retention_cutoff(
                        now - chrono::Duration::from_std(last.retention).unwrap_or_default(),
                        last.interval,
                    );
                    delete_sqlite_rollups_before_tx(
                        &tx,
                        &self.tables,
                        metric_name,
                        Some(last.interval.as_nanos() as i64),
                        dt_to_nano(cutoff),
                    )?;
                }
                if metric_name == SQLITE_MERGED_PING_LATENCY_METRIC
                    && !policy
                        .tiers
                        .iter()
                        .any(|t| t.interval == Duration::from_secs(3600))
                {
                    let cutoff = align_rollup_retention_cutoff(
                        now - chrono::Duration::from_std(policy.tiers[0].retention)
                            .unwrap_or_default(),
                        Duration::from_secs(3600),
                    );
                    delete_sqlite_rollups_before_tx(
                        &tx,
                        &self.tables,
                        metric_name,
                        Some(HOUR_NANO),
                        dt_to_nano(cutoff),
                    )?;
                }
                // Remove obsolete resolutions no longer in policy (preserving 1h for ping.latency_ms)
                let active_res: HashSet<i64> = policy
                    .tiers
                    .iter()
                    .map(|ti| ti.interval.as_nanos() as i64)
                    .collect();
                let existing_res: Vec<i64> = {
                    let mut stmt = tx
                        .prepare(&format!(
                            "SELECT DISTINCT r.resolution_nano FROM {} r JOIN {} s ON s.id = r.series_id WHERE s.metric_name = ?1
                             UNION
                             SELECT DISTINCT b.resolution_nano FROM {} b JOIN {} s ON s.id = b.series_id WHERE s.metric_name = ?1",
                            self.tables.rollup_values,
                            self.tables.series,
                            self.tables.rollup_blocks,
                            self.tables.series
                        ))
                        .map_err(|e| e.to_string())?;
                    let rows = stmt
                        .query_map(params![metric_name], |r| r.get::<_, i64>(0))
                        .map_err(|e| e.to_string())?;
                    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
                };
                let obs_durations: Vec<Duration> = existing_res
                    .into_iter()
                    .filter(|r| *r > 0 && !active_res.contains(r))
                    .map(|r| Duration::from_nanos(r as u64))
                    .collect();
                for obs in obsolete_rollup_intervals(metric_name, obs_durations) {
                    delete_sqlite_rollups_before_tx(
                        &tx,
                        &self.tables,
                        metric_name,
                        Some(obs.as_nanos() as i64),
                        i64::MAX / 2,
                    )?;
                }
                seal_sqlite_rollups_tx(&tx, &self.tables, Some(metric_name))?;
                prune_unused_sqlite_series_tx(&tx, &self.tables)?;
                tx.commit().map_err(|e| e.to_string())?;
            }
            StoreBackend::External(pool) => {
                written += pool
                    .compact_metric_tx(&self.tables, metric_name, &policy, now, need_digest)
                    .await?;
            }
        }
        Ok(written)
    }

    pub async fn cleanup_expired(&self, now: DateTime<Utc>) -> Result<u64, String> {
        self.ensure_open()?;
        let defs = self.list_metrics().await?;
        let mut deleted = 0u64;
        for def in defs {
            if self.is_virtual_metric(&def.name) || def.retention_days < 0 {
                continue;
            }
            if def.retention_days == 0 {
                deleted += self
                    .delete_series(&Query {
                        metric_name: def.name.clone(),
                        ..Default::default()
                    })
                    .await?;
                continue;
            }
            let cutoff = now - chrono::Duration::days(def.retention_days as i64);
            deleted += self.delete_before(&def.name, cutoff).await?;
        }
        Ok(deleted)
    }

    pub async fn delete_before(
        &self,
        metric_name: &str,
        before: DateTime<Utc>,
    ) -> Result<u64, String> {
        self.ensure_open()?;
        if self.is_virtual_metric(metric_name) {
            return Ok(0);
        }
        let cutoff = dt_to_nano(before);
        // Match Go DeleteBefore: only remove expired raw points; rollups follow independent tier retention.
        match &self.backend {
            StoreBackend::Sqlite { conn, .. } => {
                let mut c = conn.lock().unwrap();
                let tx = c.transaction().map_err(|e| e.to_string())?;
                let d1 = delete_sqlite_points_before_tx(&tx, &self.tables, metric_name, cutoff)?;
                prune_unused_sqlite_series_tx(&tx, &self.tables)?;
                tx.commit().map_err(|e| e.to_string())?;
                Ok(d1)
            }
            StoreBackend::External(pool) => {
                pool.delete_before(&self.tables, metric_name, cutoff, false, None)
                    .await
            }
        }
    }

    pub async fn delete_series(&self, q: &Query) -> Result<u64, String> {
        self.ensure_open()?;
        if self.is_virtual_metric(&q.metric_name) {
            return Ok(0);
        }
        match &self.backend {
            StoreBackend::Sqlite { conn, .. } => {
                let mut c = conn.lock().unwrap();
                let tx = c.transaction().map_err(|e| e.to_string())?;
                let series =
                    matching_sqlite_series(&tx, &self.tables, &q.metric_name, &q.entity_id, &q.tags)?;
                let mut deleted = 0u64;
                for s in series {
                    deleted += tx
                        .execute(
                            &format!("DELETE FROM {} WHERE series_id = ?1", self.tables.point_values),
                            params![s.id],
                        )
                        .map_err(|e| e.to_string())? as u64;
                    deleted += tx
                        .execute(
                            &format!("DELETE FROM {} WHERE series_id = ?1", self.tables.point_blocks),
                            params![s.id],
                        )
                        .map_err(|e| e.to_string())? as u64;
                    deleted += tx
                        .execute(
                            &format!("DELETE FROM {} WHERE series_id = ?1", self.tables.rollup_values),
                            params![s.id],
                        )
                        .map_err(|e| e.to_string())? as u64;
                    deleted += tx
                        .execute(
                            &format!("DELETE FROM {} WHERE series_id = ?1", self.tables.rollup_blocks),
                            params![s.id],
                        )
                        .map_err(|e| e.to_string())? as u64;
                }
                if q.entity_id.trim().is_empty() && q.tags.is_empty() {
                    tx.execute(
                        &format!(
                            "DELETE FROM {} WHERE metric_name = ?1",
                            self.tables.watermarks
                        ),
                        params![q.metric_name],
                    )
                    .map_err(|e| e.to_string())?;
                }
                prune_unused_sqlite_series_tx(&tx, &self.tables)?;
                tx.commit().map_err(|e| e.to_string())?;
                Ok(deleted)
            }
            StoreBackend::External(pool) => pool.delete_series(&self.tables, q).await,
        }
    }

    pub async fn delete_entity(&self, entity_id: &str) -> Result<u64, String> {
        self.ensure_open()?;
        match &self.backend {
            StoreBackend::Sqlite { conn, .. } => {
                let mut c = conn.lock().unwrap();
                let tx = c.transaction().map_err(|e| e.to_string())?;
                let affected = tx
                    .execute(
                        &format!("DELETE FROM {} WHERE entity_id = ?1", self.tables.series),
                        params![entity_id],
                    )
                    .map_err(|e| e.to_string())? as u64;
                // Clean any unreferenced shared axes left by CASCADE
                tx.execute(
                    &format!(
                        "DELETE FROM {} WHERE NOT EXISTS (SELECT 1 FROM {} WHERE axis_id = {}.id)",
                        self.tables.point_axes, self.tables.point_blocks, self.tables.point_axes
                    ),
                    [],
                )
                .map_err(|e| e.to_string())?;
                tx.execute(
                    &format!(
                        "DELETE FROM {} WHERE NOT EXISTS (SELECT 1 FROM {} WHERE axis_id = {}.id)",
                        self.tables.rollup_axes, self.tables.rollup_blocks, self.tables.rollup_axes
                    ),
                    [],
                )
                .map_err(|e| e.to_string())?;
                tx.commit().map_err(|e| e.to_string())?;
                Ok(affected)
            }
            StoreBackend::External(pool) => pool.delete_entity(&self.tables, entity_id).await,
        }
    }

    pub async fn entity_ids(&self, q: &Query) -> Result<Vec<String>, String> {
        self.ensure_open()?;
        let metric_name = if self.is_virtual_metric(&q.metric_name) {
            SQLITE_MERGED_PING_LATENCY_METRIC
        } else {
            &q.metric_name
        };
        let mut eff = q.clone();
        eff.metric_name = metric_name.to_string();
        let lower_nano = dt_to_nano(eff.start);
        let upper_nano = dt_to_nano(eff.end);
        let has_time_filter = lower_nano > 0 || upper_nano > 0;
        let eff_lower = if lower_nano > 0 { lower_nano } else { i64::MIN / 2 };
        let eff_upper = if upper_nano > 0 { upper_nano } else { i64::MAX / 2 };

        match &self.backend {
            StoreBackend::Sqlite { conn, .. } => {
                let c = conn.lock().unwrap();
                let series =
                    matching_sqlite_series(&c, &self.tables, metric_name, &eff.entity_id, &eff.tags)?;
                let mut seen = HashSet::new();
                let mut out = Vec::new();
                for s in series {
                    if seen.contains(&s.entity_id) {
                        continue;
                    }
                    if has_time_filter
                        && !sqlite_series_has_data_between(
                            &c,
                            &self.tables,
                            s.id,
                            eff_lower,
                            eff_upper,
                        )?
                    {
                        continue;
                    }
                    seen.insert(s.entity_id.clone());
                    out.push(s.entity_id);
                }
                out.sort();
                Ok(out)
            }
            StoreBackend::External(pool) => pool.entity_ids(&self.tables, &eff).await,
        }
    }

    pub async fn all_entity_ids(&self) -> Result<Vec<String>, String> {
        self.ensure_open()?;
        match &self.backend {
            StoreBackend::Sqlite { conn, .. } => {
                let c = conn.lock().unwrap();
                let mut stmt = c
                    .prepare(&format!(
                        "SELECT DISTINCT entity_id FROM {} ORDER BY entity_id ASC",
                        self.tables.series
                    ))
                    .map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map([], |r| r.get::<_, String>(0))
                    .map_err(|e| e.to_string())?;
                let mut out = Vec::new();
                for r in rows {
                    out.push(r.map_err(|e| e.to_string())?);
                }
                Ok(out)
            }
            StoreBackend::External(pool) => pool.all_entity_ids(&self.tables).await,
        }
    }

    pub async fn metric_entity_tag_values(
        &self,
        metric_name: &str,
        tag_key: &str,
    ) -> Result<Vec<EntityTagValue>, String> {
        self.ensure_open()?;
        let phys = if self.is_virtual_metric(metric_name) {
            SQLITE_MERGED_PING_LATENCY_METRIC
        } else {
            metric_name
        };
        match &self.backend {
            StoreBackend::Sqlite { conn, .. } => {
                let c = conn.lock().unwrap();
                let series = matching_sqlite_series(&c, &self.tables, phys, "", &BTreeMap::new())?;
                let mut set = HashSet::new();
                for s in series {
                    if let Some(v) = s.tags.get(tag_key) {
                        if !v.is_empty() {
                            set.insert(EntityTagValue {
                                entity_id: s.entity_id,
                                tag_value: v.clone(),
                            });
                        }
                    }
                }
                Ok(set.into_iter().collect())
            }
            StoreBackend::External(pool) => {
                pool.metric_entity_tag_values(&self.tables, phys, tag_key)
                    .await
            }
        }
    }

    pub async fn sqlite_files(&self) -> Result<SqliteFileSizes, String> {
        let _g = self.maintenance_mu.read().await;
        self.ensure_open()?;
        match &self.backend {
            StoreBackend::Sqlite { path, .. } => {
                let Some(ref p) = path else {
                    return Ok(SqliteFileSizes::default());
                };
                sqlite_files_at(p)
            }
            StoreBackend::External(_) => {
                Err("storage files are only available for SQLite".to_string())
            }
        }
    }

    pub async fn storage_size(&self) -> Result<i64, String> {
        let _g = self.maintenance_mu.read().await;
        self.ensure_open()?;
        match &self.backend {
            StoreBackend::Sqlite { path, .. } => {
                let Some(ref p) = path else {
                    return Ok(0);
                };
                Ok(sqlite_files_at(p)?.total())
            }
            StoreBackend::External(pool) => pool.storage_size(&self.tables).await,
        }
    }

    pub async fn checkpoint_wal(&self) -> Result<(), String> {
        let _g = self.maintenance_mu.write().await;
        self.ensure_open()?;
        match &self.backend {
            StoreBackend::Sqlite { conn, .. } => {
                let c = conn.lock().unwrap();
                sqlite_checkpoint(&c)
            }
            StoreBackend::External(_) => Ok(()),
        }
    }

    pub async fn reclaim_space(&self) -> Result<(), String> {
        let _g = self.maintenance_mu.write().await;
        self.ensure_open()?;
        match &self.backend {
            StoreBackend::Sqlite { conn, .. } => {
                let mut c = conn.lock().unwrap();
                {
                    let tx = c.transaction().map_err(|e| e.to_string())?;
                    seal_sqlite_points_tx(&tx, &self.tables, "", i64::MAX)?;
                    seal_sqlite_rollups_tx(&tx, &self.tables, None)?;
                    prune_unused_sqlite_series_tx(&tx, &self.tables)?;
                    tx.commit().map_err(|e| e.to_string())?;
                }
                sqlite_checkpoint(&c)?;
                c.execute_batch("VACUUM;")
                    .map_err(|e| format!("metric: vacuum sqlite database: {e}"))?;
                sqlite_checkpoint(&c)?;
                c.execute_batch("PRAGMA optimize;")
                    .map_err(|e| format!("metric: optimize sqlite query planner: {e}"))?;
                sqlite_checkpoint(&c)
            }
            StoreBackend::External(pool) => pool.reclaim_space(&self.tables).await,
        }
    }

    pub async fn backup_sqlite(&self, dest: &Path) -> Result<(), String> {
        let _g = self.maintenance_mu.write().await;
        self.ensure_open()?;
        match &self.backend {
            StoreBackend::Sqlite { conn, .. } => {
                if let Some(parent) = dest.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)
                            .map_err(|e| format!("create backup dir: {e}"))?;
                    }
                }
                if dest.exists() {
                    fs::remove_file(dest).map_err(|e| format!("remove old backup: {e}"))?;
                }
                let abs = if dest.is_absolute() {
                    dest.to_path_buf()
                } else {
                    std::env::current_dir()
                        .map_err(|e| e.to_string())?
                        .join(dest)
                };
                let safe = abs.to_string_lossy().replace('\\', "/").replace('\'', "''");
                let c = conn.lock().unwrap();
                c.execute_batch(&format!("VACUUM INTO '{safe}';"))
                    .map_err(|e| format!("metric: back up SQLite database: {e}"))?;
                Ok(())
            }
            StoreBackend::External(_) => {
                Err("consistent file backup is only available for SQLite".to_string())
            }
        }
    }

    /// Seals all hot points & rollups immediately (useful for compaction verification and tests).
    pub async fn seal_all_sqlite_blocks(&self) -> Result<(), String> {
        self.ensure_open()?;
        if let StoreBackend::Sqlite { ref conn, .. } = self.backend {
            let mut c = conn.lock().unwrap();
            let tx = c.transaction().map_err(|e| e.to_string())?;
            seal_sqlite_points_tx(&tx, &self.tables, "", i64::MAX)?;
            seal_sqlite_rollups_tx(&tx, &self.tables, None)?;
            tx.commit().map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

// --- SQLite V9 Implementation ---

fn extract_sqlite_path(dsn: &str) -> Option<PathBuf> {
    let trimmed = dsn.trim();
    if trimmed == ":memory:" || trimmed.to_ascii_lowercase().contains("mode=memory") {
        return None;
    }
    let clean = trimmed
        .strip_prefix("sqlite3://")
        .or_else(|| trimmed.strip_prefix("sqlite://"))
        .or_else(|| trimmed.strip_prefix("file:"))
        .unwrap_or(trimmed)
        .split('?')
        .next()
        .unwrap_or("");
    if clean.is_empty() || clean == ":memory:" {
        None
    } else {
        Some(PathBuf::from(clean))
    }
}

fn open_sqlite_v9(cfg: &Config, t: &TableNames) -> Result<(Connection, Option<PathBuf>), String> {
    let file_path = extract_sqlite_path(&cfg.dsn);
    if let Some(ref p) = file_path {
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| format!("create metric db dir: {e}"))?;
            }
        }
    }

    let conn = match &file_path {
        Some(p) => Connection::open(p).map_err(|e| format!("open metric sqlite: {e}"))?,
        None => Connection::open_in_memory().map_err(|e| format!("open memory sqlite: {e}"))?,
    };

    let cache_kb = if cfg.sqlite_cache_size_kb > 0 {
        cfg.sqlite_cache_size_kb
    } else {
        4096
    };
    conn.execute_batch(&format!(
        "PRAGMA journal_mode = WAL;
         PRAGMA foreign_keys = ON;
         PRAGMA synchronous = NORMAL;
         PRAGMA busy_timeout = 5000;
         PRAGMA cache_size = -{cache_kb};
         PRAGMA mmap_size = 0;
         PRAGMA wal_autocheckpoint = 256;
         PRAGMA journal_size_limit = 1048576;
         PRAGMA temp_store = MEMORY;"
    ))
    .map_err(|e| format!("configure metric sqlite: {e}"))?;

    // Check existing schema version: strictly reject pre-V9 non-empty DBs (no legacy V1-V8 upgrade).
    let existing_objects: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%'",
            [],
            |r| r.get(0),
        )
        .map_err(|e| format!("inspect metric sqlite schema: {e}"))?;
    let user_version: i32 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(|e| format!("inspect metric sqlite user_version: {e}"))?;

    if existing_objects > 0 && user_version < SQLITE_STORAGE_VERSION_CURRENT {
        return Err(format!(
            "metric: SQLite storage V{user_version} is not supported; Lite-Plus requires SQLite V{SQLITE_STORAGE_VERSION_CURRENT} (user_version = {SQLITE_STORAGE_VERSION_CURRENT})"
        ));
    }

    if cfg.auto_migrate && existing_objects == 0 {
        conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL;")
            .map_err(|e| format!("metric: enable incremental auto_vacuum: {e}"))?;
        let ddl = build_sqlite_v9_ddl(t);
        conn.execute_batch(&ddl)
            .map_err(|e| format!("metric: create SQLite V9 schema: {e}"))?;
        conn.execute_batch(&format!(
            "PRAGMA user_version = {SQLITE_STORAGE_VERSION_CURRENT};"
        ))
        .map_err(|e| format!("metric: set user_version = 9: {e}"))?;
    } else if existing_objects > 0 {
        // Ensure V9 physical tables exist
        for tbl in [&t.series, &t.point_blocks, &t.rollup_blocks] {
            let exists: Option<String> = conn
                .query_row(
                    "SELECT type FROM sqlite_master WHERE name = ?1 AND type = 'table'",
                    params![tbl],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| e.to_string())?;
            if exists.is_none() {
                return Err(format!(
                    "metric: SQLite V9 table {tbl} is missing in existing database"
                ));
            }
        }
    }

    Ok((conn, file_path))
}

fn build_sqlite_v9_ddl(t: &TableNames) -> String {
    format!(
        r#"
        CREATE TABLE IF NOT EXISTS {defs} (
            name VARCHAR(191) PRIMARY KEY,
            type VARCHAR(32) NOT NULL,
            unit VARCHAR(64) NOT NULL DEFAULT '',
            description TEXT NOT NULL DEFAULT '',
            retention_days INTEGER NOT NULL DEFAULT 0,
            metadata TEXT NOT NULL,
            created_at BIGINT NOT NULL,
            updated_at BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS {wm} (
            metric_name VARCHAR(191) PRIMARY KEY,
            watermark_nano BIGINT NOT NULL,
            updated_at BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS {series} (
            id INTEGER PRIMARY KEY,
            metric_name VARCHAR(191) NOT NULL,
            entity_id VARCHAR(191) NOT NULL,
            tags_hash VARCHAR(64) NOT NULL,
            tags TEXT NOT NULL,
            UNIQUE(metric_name, entity_id, tags_hash)
        );
        CREATE INDEX IF NOT EXISTS {prefix}_series_entity_idx ON {series} (entity_id);
        CREATE TABLE IF NOT EXISTS {pv} (
            series_id INTEGER NOT NULL REFERENCES {series}(id) ON DELETE CASCADE,
            ts_nano BIGINT NOT NULL,
            value DOUBLE PRECISION NOT NULL,
            labels TEXT NOT NULL,
            created_at BIGINT NOT NULL,
            PRIMARY KEY(series_id, ts_nano)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS {rv} (
            series_id INTEGER NOT NULL REFERENCES {series}(id) ON DELETE CASCADE,
            resolution_nano BIGINT NOT NULL,
            bucket_nano BIGINT NOT NULL,
            count BIGINT NOT NULL,
            loss_count BIGINT NOT NULL DEFAULT 0,
            sum DOUBLE PRECISION NOT NULL,
            sum_sq DOUBLE PRECISION NOT NULL,
            min_val DOUBLE PRECISION NOT NULL,
            max_val DOUBLE PRECISION NOT NULL,
            first_val DOUBLE PRECISION NOT NULL,
            first_ts BIGINT NOT NULL,
            last_val DOUBLE PRECISION NOT NULL,
            last_ts BIGINT NOT NULL,
            digest BLOB,
            created_at BIGINT NOT NULL,
            PRIMARY KEY(series_id, resolution_nano, bucket_nano)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS {pa} (
            id INTEGER PRIMARY KEY,
            hash BLOB NOT NULL UNIQUE,
            codec INTEGER NOT NULL,
            checksum INTEGER NOT NULL,
            point_count INTEGER NOT NULL,
            payload BLOB NOT NULL,
            CHECK(point_count > 0)
        );
        CREATE TABLE IF NOT EXISTS {pb} (
            series_id INTEGER NOT NULL REFERENCES {series}(id) ON DELETE CASCADE,
            start_nano BIGINT NOT NULL,
            end_nano BIGINT NOT NULL,
            point_count INTEGER NOT NULL,
            codec INTEGER NOT NULL,
            checksum INTEGER NOT NULL,
            payload BLOB NOT NULL,
            axis_id INTEGER REFERENCES {pa}(id),
            PRIMARY KEY(series_id, start_nano),
            CHECK(end_nano >= start_nano),
            CHECK(point_count > 0)
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS {prefix}_point_blocks_time_idx ON {pb} (start_nano, end_nano);
        CREATE INDEX IF NOT EXISTS {prefix}_point_blocks_axis_idx ON {pb} (axis_id);
        CREATE TRIGGER IF NOT EXISTS {prefix}_point_axis_gc
            AFTER DELETE ON {pb}
            WHEN OLD.axis_id IS NOT NULL
            BEGIN
                DELETE FROM {pa} WHERE id = OLD.axis_id
                  AND NOT EXISTS (SELECT 1 FROM {pb} WHERE axis_id = OLD.axis_id);
            END;
        CREATE TABLE IF NOT EXISTS {ra} (
            id INTEGER PRIMARY KEY,
            hash BLOB NOT NULL UNIQUE,
            codec INTEGER NOT NULL,
            checksum INTEGER NOT NULL,
            bucket_count INTEGER NOT NULL,
            payload BLOB NOT NULL,
            CHECK(bucket_count > 0)
        );
        CREATE TABLE IF NOT EXISTS {rb} (
            series_id INTEGER NOT NULL REFERENCES {series}(id) ON DELETE CASCADE,
            resolution_nano BIGINT NOT NULL,
            start_nano BIGINT NOT NULL,
            end_nano BIGINT NOT NULL,
            bucket_count INTEGER NOT NULL,
            codec INTEGER NOT NULL,
            checksum INTEGER NOT NULL,
            payload BLOB NOT NULL,
            digest_codec INTEGER NOT NULL DEFAULT 0,
            digest_checksum INTEGER NOT NULL DEFAULT 0,
            digest_payload BLOB,
            axis_id INTEGER REFERENCES {ra}(id),
            PRIMARY KEY(series_id, resolution_nano, start_nano),
            CHECK(end_nano >= start_nano),
            CHECK(bucket_count > 0)
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS {prefix}_rollup_blocks_time_idx ON {rb} (resolution_nano, start_nano, end_nano);
        CREATE INDEX IF NOT EXISTS {prefix}_rollup_blocks_axis_idx ON {rb} (axis_id);
        CREATE TRIGGER IF NOT EXISTS {prefix}_rollup_axis_gc
            AFTER DELETE ON {rb}
            WHEN OLD.axis_id IS NOT NULL
            BEGIN
                DELETE FROM {ra} WHERE id = OLD.axis_id
                  AND NOT EXISTS (SELECT 1 FROM {rb} WHERE axis_id = OLD.axis_id);
            END;
        CREATE VIEW IF NOT EXISTS {points} AS
            SELECT p.series_id AS id, s.metric_name, s.entity_id, s.tags_hash,
                   p.ts_nano, p.value, s.tags, p.labels, p.created_at
            FROM {pv} p JOIN {series} s ON s.id = p.series_id;
        CREATE VIEW IF NOT EXISTS {rollups} AS
            SELECT r.series_id AS id, s.metric_name, s.entity_id, s.tags_hash, s.tags,
                   r.resolution_nano, r.bucket_nano, r.count, r.sum, r.sum_sq,
                   r.min_val, r.max_val, r.first_val, r.first_ts, r.last_val, r.last_ts,
                   r.digest, r.created_at
            FROM {rv} r JOIN {series} s ON s.id = r.series_id;
        CREATE TRIGGER IF NOT EXISTS {prefix}points_insert_v3 INSTEAD OF INSERT ON {points} BEGIN
            INSERT INTO {series} (metric_name, entity_id, tags_hash, tags)
            VALUES (NEW.metric_name, NEW.entity_id, NEW.tags_hash, NEW.tags)
            ON CONFLICT(metric_name, entity_id, tags_hash) DO UPDATE SET tags = excluded.tags;
            INSERT INTO {pv} (series_id, ts_nano, value, labels, created_at)
            SELECT id, NEW.ts_nano, NEW.value, NEW.labels, NEW.created_at FROM {series}
            WHERE metric_name = NEW.metric_name AND entity_id = NEW.entity_id AND tags_hash = NEW.tags_hash
            ON CONFLICT(series_id, ts_nano) DO UPDATE SET
                value = excluded.value, labels = excluded.labels, created_at = excluded.created_at;
        END;
        CREATE TRIGGER IF NOT EXISTS {prefix}points_delete_v3 INSTEAD OF DELETE ON {points} BEGIN
            DELETE FROM {pv} WHERE series_id = OLD.id AND ts_nano = OLD.ts_nano;
        END;
        CREATE TRIGGER IF NOT EXISTS {prefix}rollups_insert_v3 INSTEAD OF INSERT ON {rollups} BEGIN
            INSERT INTO {series} (metric_name, entity_id, tags_hash, tags)
            VALUES (NEW.metric_name, NEW.entity_id, NEW.tags_hash, NEW.tags)
            ON CONFLICT(metric_name, entity_id, tags_hash) DO UPDATE SET tags = excluded.tags;
            INSERT INTO {rv}
             (series_id, resolution_nano, bucket_nano, count, sum, sum_sq, min_val, max_val,
              first_val, first_ts, last_val, last_ts, digest, created_at)
            SELECT id, NEW.resolution_nano, NEW.bucket_nano, NEW.count, NEW.sum, NEW.sum_sq,
                   NEW.min_val, NEW.max_val, NEW.first_val, NEW.first_ts, NEW.last_val, NEW.last_ts,
                   NEW.digest, NEW.created_at FROM {series}
            WHERE metric_name = NEW.metric_name AND entity_id = NEW.entity_id AND tags_hash = NEW.tags_hash
            ON CONFLICT(series_id, resolution_nano, bucket_nano) DO UPDATE SET
                count = excluded.count, sum = excluded.sum, sum_sq = excluded.sum_sq,
                min_val = excluded.min_val, max_val = excluded.max_val,
                first_val = excluded.first_val, first_ts = excluded.first_ts,
                last_val = excluded.last_val, last_ts = excluded.last_ts,
                digest = excluded.digest, created_at = excluded.created_at;
        END;
        CREATE TRIGGER IF NOT EXISTS {prefix}rollups_delete_v3 INSTEAD OF DELETE ON {rollups} BEGIN
            DELETE FROM {rv} WHERE series_id = OLD.id AND resolution_nano = OLD.resolution_nano AND bucket_nano = OLD.bucket_nano;
        END;
        "#,
        prefix = t.prefix,
        defs = t.definitions,
        wm = t.watermarks,
        series = t.series,
        pv = t.point_values,
        rv = t.rollup_values,
        pa = t.point_axes,
        pb = t.point_blocks,
        ra = t.rollup_axes,
        rb = t.rollup_blocks,
        points = t.points,
        rollups = t.rollups,
    )
}

fn list_metrics_sqlite(conn: &Connection, t: &TableNames) -> Result<Vec<Definition>, String> {
    let mut stmt = conn
        .prepare(&format!(
            "SELECT name, type, unit, description, retention_days, metadata, created_at, updated_at
             FROM {} ORDER BY name ASC",
            t.definitions
        ))
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |r| {
            let meta_str: String = r.get::<_, Option<String>>(5)?.unwrap_or_default();
            Ok(Definition {
                name: r.get(0)?,
                r#type: MetricType::from_str_opt(&r.get::<_, String>(1)?).unwrap_or(MetricType::Gauge),
                unit: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                description: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                retention_days: r.get(4)?,
                metadata: decode_string_map(&meta_str).unwrap_or_default(),
                created_at: nano_to_dt(r.get(6)?),
                updated_at: nano_to_dt(r.get(7)?),
            })
        })
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| e.to_string())?);
    }
    Ok(out)
}

fn ensure_series_id_tx(
    tx: &Transaction<'_>,
    t: &TableNames,
    metric_name: &str,
    entity_id: &str,
    tags_hash: &str,
    tags_json: &str,
) -> Result<i64, String> {
    tx.execute(
        &format!(
            "INSERT INTO {} (metric_name, entity_id, tags_hash, tags) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(metric_name, entity_id, tags_hash) DO NOTHING",
            t.series
        ),
        params![metric_name, entity_id, tags_hash, tags_json],
    )
    .map_err(|e| e.to_string())?;
    tx.query_row(
        &format!(
            "SELECT id FROM {} WHERE metric_name = ?1 AND entity_id = ?2 AND tags_hash = ?3",
            t.series
        ),
        params![metric_name, entity_id, tags_hash],
        |r| r.get::<_, i64>(0),
    )
    .map_err(|e| e.to_string())
}

fn write_batch_sqlite_tx(
    tx: &Transaction<'_>,
    t: &TableNames,
    points: &[Point],
    now_nano: i64,
) -> Result<(), String> {
    let mut series_cache: HashMap<(String, String, String), i64> = HashMap::new();
    let mut insert_stmt = tx
        .prepare_cached(&format!(
            "INSERT INTO {} (series_id, ts_nano, value, labels, created_at) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(series_id, ts_nano) DO UPDATE SET
                value = excluded.value, labels = excluded.labels, created_at = excluded.created_at",
            t.point_values
        ))
        .map_err(|e| e.to_string())?;
    for pt in points {
        let (th, tj) = tags_fingerprint(&pt.tags);
        let key = (pt.metric_name.clone(), pt.entity_id.clone(), th.clone());
        let sid = if let Some(&id) = series_cache.get(&key) {
            id
        } else {
            let id = ensure_series_id_tx(tx, t, &pt.metric_name, &pt.entity_id, &th, &tj)?;
            series_cache.insert(key, id);
            id
        };
        let labels_json = encode_string_map(&pt.labels);
        let created = if pt.created_at > 0 { pt.created_at } else { now_nano };
        insert_stmt
            .execute(params![sid, dt_to_nano(pt.timestamp), pt.value, labels_json, created])
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn matching_sqlite_series(
    conn: &Connection,
    t: &TableNames,
    metric_name: &str,
    entity_id: &str,
    tags: &BTreeMap<String, String>,
) -> Result<Vec<SeriesInfo>, String> {
    let mut conds = Vec::new();
    let mut bound: Vec<rusqlite::types::Value> = Vec::new();
    if !metric_name.trim().is_empty() {
        bound.push(rusqlite::types::Value::Text(metric_name.to_string()));
        conds.push(format!("metric_name = ?{}", bound.len()));
    }
    if !entity_id.trim().is_empty() {
        bound.push(rusqlite::types::Value::Text(entity_id.to_string()));
        conds.push(format!("entity_id = ?{}", bound.len()));
    }
    let where_clause = if conds.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", conds.join(" AND "))
    };
    let sql = format!(
        "SELECT id, metric_name, entity_id, tags_hash, tags FROM {} {where_clause} ORDER BY id ASC",
        t.series
    );
    let refs: Vec<&dyn rusqlite::ToSql> = bound.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
    let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(refs.as_slice(), |r| {
            let tags_json: String = r.get::<_, Option<String>>(4)?.unwrap_or_else(|| "{}".into());
            let parsed = decode_string_map(&tags_json).unwrap_or_default();
            Ok(SeriesInfo {
                id: r.get(0)?,
                metric_name: r.get(1)?,
                entity_id: r.get(2)?,
                tags_hash: r.get(3)?,
                tags_json,
                tags: parsed,
            })
        })
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for r in rows {
        let s = r.map_err(|e| e.to_string())?;
        if tags.is_empty() || tags.iter().all(|(k, v)| s.tags.get(k) == Some(v)) {
            out.push(s);
        }
    }
    Ok(out)
}

fn query_sqlite_v9(conn: &Connection, t: &TableNames, q: &Query) -> Result<Vec<Point>, String> {
    let series = matching_sqlite_series(conn, t, &q.metric_name, &q.entity_id, &q.tags)?;
    if series.is_empty() {
        return Ok(Vec::new());
    }
    let start_nano = dt_to_nano(q.start);
    let end_nano = dt_to_nano(q.end);
    let series_by_id: HashMap<i64, SeriesInfo> = series.into_iter().map(|s| (s.id, s)).collect();
    let mut stored: HashMap<(i64, i64), BlockPoint> = HashMap::new();

    for &sid in series_by_id.keys() {
        // 1. Sealed point blocks
        let mut bstmt = conn
            .prepare_cached(&format!(
                "SELECT b.start_nano, b.end_nano, b.point_count, b.codec, b.checksum, b.payload,
                        a.codec, a.checksum, a.payload
                 FROM {} AS b LEFT JOIN {} AS a ON a.id = b.axis_id
                 WHERE b.series_id = ?1 AND b.end_nano >= ?2 AND b.start_nano <= ?3
                 ORDER BY b.start_nano ASC",
                t.point_blocks, t.point_axes
            ))
            .map_err(|e| e.to_string())?;
        let brows = bstmt
            .query_map(params![sid, start_nano, end_nano], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)? as usize,
                    r.get::<_, i32>(3)?,
                    r.get::<_, i64>(4)? as u32,
                    r.get::<_, Vec<u8>>(5)?,
                    r.get::<_, Option<i32>>(6)?.unwrap_or(0),
                    r.get::<_, Option<i64>>(7)?.unwrap_or(0) as u32,
                    r.get::<_, Option<Vec<u8>>>(8)?.unwrap_or_default(),
                ))
            })
            .map_err(|e| e.to_string())?;
        for row in brows {
            let (b_start, b_end, cnt, codec, csum, payload, a_codec, a_csum, a_payload) =
                row.map_err(|e| e.to_string())?;
            let pts = decode_stored_point_block(
                codec, cnt, csum, &payload, a_codec, a_csum, &a_payload,
            )?;
            if pts.is_empty()
                || pts[0].timestamp != b_start
                || pts[pts.len() - 1].timestamp != b_end
            {
                return Err(format!(
                    "metric: SQLite V9 point block boundary mismatch for series={sid} start={b_start}"
                ));
            }
            for pt in pts {
                if pt.timestamp >= start_nano && pt.timestamp <= end_nano {
                    stored.insert((sid, pt.timestamp), pt);
                }
            }
        }

        // 2. Hot points (win over sealed blocks on timestamp collision)
        let mut hstmt = conn
            .prepare_cached(&format!(
                "SELECT ts_nano, value, labels, created_at FROM {}
                 WHERE series_id = ?1 AND ts_nano >= ?2 AND ts_nano <= ?3",
                t.point_values
            ))
            .map_err(|e| e.to_string())?;
        let hrows = hstmt
            .query_map(params![sid, start_nano, end_nano], |r| {
                let ts: i64 = r.get(0)?;
                let val: f64 = r.get(1)?;
                let labels: String = r.get::<_, Option<String>>(2)?.unwrap_or_else(|| "{}".into());
                let created: i64 = r.get(3)?;
                Ok(BlockPoint {
                    timestamp: ts,
                    value_bits: val.to_bits(),
                    labels,
                    created_at: created,
                })
            })
            .map_err(|e| e.to_string())?;
        for row in hrows {
            let pt = row.map_err(|e| e.to_string())?;
            stored.insert((sid, pt.timestamp), pt);
        }
    }

    let mut points: Vec<Point> = stored
        .into_iter()
        .map(|((sid, _), bp)| {
            let s = &series_by_id[&sid];
            Point {
                metric_name: s.metric_name.clone(),
                entity_id: s.entity_id.clone(),
                timestamp: nano_to_dt(bp.timestamp),
                value: f64::from_bits(bp.value_bits),
                tags: s.tags.clone(),
                labels: decode_string_map(&bp.labels).unwrap_or_default(),
                created_at: bp.created_at,
            }
        })
        .collect();

    points.sort_by(|a, b| {
        let ord = dt_to_nano(a.timestamp).cmp(&dt_to_nano(b.timestamp));
        let ord = match q.order {
            Order::Asc => ord,
            Order::Desc => ord.reverse(),
        };
        ord.then_with(|| a.entity_id.cmp(&b.entity_id))
    });
    if q.offset > 0 {
        if q.offset >= points.len() {
            points.clear();
        } else {
            points.drain(..q.offset);
        }
    }
    if q.limit > 0 && points.len() > q.limit {
        points.truncate(q.limit);
    }
    Ok(points)
}

fn store_point_axis_tx(tx: &Transaction<'_>, t: &TableNames, enc: &EncodedPointBlock) -> Result<i64, String> {
    let mut hasher = Sha256::new();
    hasher.update(&enc.axis_payload);
    let hash = hasher.finalize();
    tx.execute(
        &format!(
            "INSERT OR IGNORE INTO {} (hash, codec, checksum, point_count, payload) VALUES (?1, ?2, ?3, ?4, ?5)",
            t.point_axes
        ),
        params![
            &hash[..],
            enc.axis_codec,
            enc.axis_checksum as i64,
            enc.count as i64,
            &enc.axis_payload
        ],
    )
    .map_err(|e| e.to_string())?;
    tx.query_row(
        &format!("SELECT id FROM {} WHERE hash = ?1", t.point_axes),
        params![&hash[..]],
        |r| r.get::<_, i64>(0),
    )
    .map_err(|e| e.to_string())
}

fn write_sqlite_point_blocks_tx(
    tx: &Transaction<'_>,
    t: &TableNames,
    series_id: i64,
    mut points: Vec<BlockPoint>,
) -> Result<(), String> {
    if points.is_empty() {
        return Ok(());
    }
    points.sort_by_key(|p| p.timestamp);
    for chunk in points.chunks(SQLITE_V4_BLOCK_POINT_LIMIT) {
        let enc = encode_point_block_v6(chunk)?;
        let axis_id = store_point_axis_tx(tx, t, &enc)?;
        tx.execute(
            &format!(
                "INSERT INTO {} (series_id, start_nano, end_nano, point_count, codec, checksum, payload, axis_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                t.point_blocks
            ),
            params![
                series_id,
                enc.start_nano,
                enc.end_nano,
                enc.count as i64,
                enc.codec,
                enc.checksum as i64,
                enc.payload,
                axis_id
            ],
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn seal_sqlite_points_tx(
    tx: &Transaction<'_>,
    t: &TableNames,
    metric_name: &str,
    before_nano: i64,
) -> Result<usize, String> {
    let series_ids: Vec<i64> = if metric_name.is_empty() {
        let mut stmt = tx
            .prepare(&format!(
                "SELECT DISTINCT series_id FROM {} WHERE ts_nano < ?1 ORDER BY series_id ASC",
                t.point_values
            ))
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![before_nano], |r| r.get::<_, i64>(0))
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
    } else {
        let mut stmt = tx
            .prepare(&format!(
                "SELECT DISTINCT p.series_id FROM {} p JOIN {} s ON s.id = p.series_id
                 WHERE s.metric_name = ?1 AND p.ts_nano < ?2 ORDER BY p.series_id ASC",
                t.point_values, t.series
            ))
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![metric_name, before_nano], |r| r.get::<_, i64>(0))
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
    };

    let mut sealed = 0usize;
    for sid in series_ids {
        // Load all hot points < before_nano
        let mut hstmt = tx
            .prepare(&format!(
                "SELECT ts_nano, value, labels, created_at FROM {}
                 WHERE series_id = ?1 AND ts_nano < ?2 ORDER BY ts_nano ASC",
                t.point_values
            ))
            .map_err(|e| e.to_string())?;
        let hot: Vec<BlockPoint> = hstmt
            .query_map(params![sid, before_nano], |r| {
                Ok(BlockPoint {
                    timestamp: r.get(0)?,
                    value_bits: r.get::<_, f64>(1)?.to_bits(),
                    labels: r.get::<_, Option<String>>(2)?.unwrap_or_else(|| "{}".into()),
                    created_at: r.get(3)?,
                })
            })
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        drop(hstmt);
        if hot.is_empty() {
            continue;
        }
        let min_hot = hot[0].timestamp;
        let max_hot = hot[hot.len() - 1].timestamp;

        // Check existing blocks overlapping or the partial tail block
        let mut by_ts: BTreeMap<i64, BlockPoint> = BTreeMap::new();
        let mut to_delete_starts: Vec<i64> = Vec::new();
        {
            let mut bstmt = tx
                .prepare(&format!(
                    "SELECT b.start_nano, b.end_nano, b.point_count, b.codec, b.checksum, b.payload,
                            a.codec, a.checksum, a.payload
                     FROM {} AS b LEFT JOIN {} AS a ON a.id = b.axis_id
                     WHERE b.series_id = ?1 AND (
                        (b.end_nano >= ?2 AND b.start_nano <= ?3)
                        OR (b.end_nano < ?2 AND b.point_count < ?4)
                     )
                     ORDER BY b.start_nano ASC",
                    t.point_blocks, t.point_axes
                ))
                .map_err(|e| e.to_string())?;
            let brows = bstmt
                .query_map(
                    params![sid, min_hot, max_hot, SQLITE_V4_BLOCK_POINT_LIMIT as i64],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, i64>(2)? as usize,
                            r.get::<_, i32>(3)?,
                            r.get::<_, i64>(4)? as u32,
                            r.get::<_, Vec<u8>>(5)?,
                            r.get::<_, Option<i32>>(6)?.unwrap_or(0),
                            r.get::<_, Option<i64>>(7)?.unwrap_or(0) as u32,
                            r.get::<_, Option<Vec<u8>>>(8)?.unwrap_or_default(),
                        ))
                    },
                )
                .map_err(|e| e.to_string())?;
            for row in brows {
                let (b_start, cnt, codec, csum, payload, a_codec, a_csum, a_payload) =
                    row.map_err(|e| e.to_string())?;
                to_delete_starts.push(b_start);
                for pt in decode_stored_point_block(
                    codec, cnt, csum, &payload, a_codec, a_csum, &a_payload,
                )? {
                    by_ts.insert(pt.timestamp, pt);
                }
            }
        }
        for s in to_delete_starts {
            tx.execute(
                &format!(
                    "DELETE FROM {} WHERE series_id = ?1 AND start_nano = ?2",
                    t.point_blocks
                ),
                params![sid, s],
            )
            .map_err(|e| e.to_string())?;
        }
        sealed += hot.len();
        for pt in hot {
            by_ts.insert(pt.timestamp, pt);
        }
        tx.execute(
            &format!(
                "DELETE FROM {} WHERE series_id = ?1 AND ts_nano < ?2",
                t.point_values
            ),
            params![sid, before_nano],
        )
        .map_err(|e| e.to_string())?;
        write_sqlite_point_blocks_tx(tx, t, sid, by_ts.into_values().collect())?;
    }
    Ok(sealed)
}

fn store_rollup_axis_tx(
    tx: &Transaction<'_>,
    t: &TableNames,
    enc: &EncodedRollupBlock,
) -> Result<i64, String> {
    let mut hasher = Sha256::new();
    hasher.update(&enc.axis_payload);
    let hash = hasher.finalize();
    tx.execute(
        &format!(
            "INSERT OR IGNORE INTO {} (hash, codec, checksum, bucket_count, payload) VALUES (?1, ?2, ?3, ?4, ?5)",
            t.rollup_axes
        ),
        params![
            &hash[..],
            enc.axis_codec,
            enc.axis_checksum as i64,
            enc.count as i64,
            &enc.axis_payload
        ],
    )
    .map_err(|e| e.to_string())?;
    tx.query_row(
        &format!("SELECT id FROM {} WHERE hash = ?1", t.rollup_axes),
        params![&hash[..]],
        |r| r.get::<_, i64>(0),
    )
    .map_err(|e| e.to_string())
}

fn write_sqlite_rollup_blocks_tx(
    tx: &Transaction<'_>,
    t: &TableNames,
    series_id: i64,
    resolution: i64,
    mut records: Vec<RollupRecord>,
) -> Result<(), String> {
    if records.is_empty() {
        return Ok(());
    }
    records.sort_by_key(|r| r.bucket_nano);
    for chunk in records.chunks(SQLITE_V4_ROLLUP_BLOCK_LIMIT) {
        let enc = encode_rollup_block_v9(chunk)?;
        let axis_id = store_rollup_axis_tx(tx, t, &enc)?;
        tx.execute(
            &format!(
                "INSERT INTO {} (series_id, resolution_nano, start_nano, end_nano, bucket_count,
                    codec, checksum, payload, digest_codec, digest_checksum, digest_payload, axis_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                t.rollup_blocks
            ),
            params![
                series_id,
                resolution,
                enc.start_nano,
                enc.end_nano,
                enc.count as i64,
                enc.codec,
                enc.checksum as i64,
                enc.payload,
                enc.digest_codec,
                enc.digest_checksum as i64,
                enc.digest_payload,
                axis_id
            ],
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn query_sqlite_v9_rollups(
    conn: &Connection,
    t: &TableNames,
    metric_name: &str,
    entity_id: &str,
    tags: &BTreeMap<String, String>,
    resolution: i64,
    lower: i64,
    upper: i64,
    need_digest: bool,
) -> Result<Vec<StoredRollupRow>, String> {
    let series = matching_sqlite_series(conn, t, metric_name, entity_id, tags)?;
    let mut out = Vec::new();
    for s in series {
        let mut by_bucket: BTreeMap<i64, RollupRecord> = BTreeMap::new();
        {
            let mut bstmt = conn
                .prepare_cached(&format!(
                    "SELECT b.start_nano, b.end_nano, b.bucket_count, b.codec, b.checksum, b.payload,
                            b.digest_codec, b.digest_checksum, b.digest_payload,
                            a.codec, a.checksum, a.payload
                     FROM {} AS b LEFT JOIN {} AS a ON a.id = b.axis_id
                     WHERE b.series_id = ?1 AND b.resolution_nano = ?2
                       AND b.end_nano >= ?3 AND b.start_nano <= ?4
                     ORDER BY b.start_nano ASC",
                    t.rollup_blocks, t.rollup_axes
                ))
                .map_err(|e| e.to_string())?;
            let brows = bstmt
                .query_map(params![s.id, resolution, lower, upper], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)? as usize,
                        r.get::<_, i32>(3)?,
                        r.get::<_, i64>(4)? as u32,
                        r.get::<_, Vec<u8>>(5)?,
                        r.get::<_, i32>(6)?,
                        r.get::<_, i64>(7)? as u32,
                        r.get::<_, Option<Vec<u8>>>(8)?.unwrap_or_default(),
                        r.get::<_, Option<i32>>(9)?.unwrap_or(0),
                        r.get::<_, Option<i64>>(10)?.unwrap_or(0) as u32,
                        r.get::<_, Option<Vec<u8>>>(11)?.unwrap_or_default(),
                    ))
                })
                .map_err(|e| e.to_string())?;
            for row in brows {
                let (
                    b_start,
                    b_end,
                    cnt,
                    codec,
                    csum,
                    payload,
                    d_codec,
                    d_csum,
                    d_payload,
                    a_codec,
                    a_csum,
                    a_payload,
                ) = row.map_err(|e| e.to_string())?;
                let recs = decode_stored_rollup_block(
                    codec,
                    cnt,
                    csum,
                    &payload,
                    a_codec,
                    a_csum,
                    &a_payload,
                    d_codec,
                    d_csum,
                    &d_payload,
                    need_digest,
                )?;
                if recs.is_empty()
                    || recs[0].bucket_nano != b_start
                    || recs[recs.len() - 1].bucket_nano != b_end
                {
                    return Err(format!(
                        "metric: SQLite V9 rollup block boundary mismatch for series={} start={b_start}",
                        s.id
                    ));
                }
                for rec in recs {
                    if rec.bucket_nano >= lower && rec.bucket_nano <= upper {
                        by_bucket.insert(rec.bucket_nano, rec);
                    }
                }
            }
        }
        {
            let mut hstmt = conn
                .prepare_cached(&format!(
                    "SELECT bucket_nano, count, loss_count, sum, sum_sq, min_val, max_val,
                            first_val, first_ts, last_val, last_ts, digest, created_at
                     FROM {}
                     WHERE series_id = ?1 AND resolution_nano = ?2 AND bucket_nano >= ?3 AND bucket_nano <= ?4",
                    t.rollup_values
                ))
                .map_err(|e| e.to_string())?;
            let hrows = hstmt
                .query_map(params![s.id, resolution, lower, upper], scan_rollup_record)
                .map_err(|e| e.to_string())?;
            for row in hrows {
                let rec = row.map_err(|e| e.to_string())?;
                by_bucket.insert(rec.bucket_nano, rec);
            }
        }
        for (_, rec) in by_bucket {
            let b = RollupBucket::from_record(&rec, s.tags_hash.clone(), s.tags_json.clone(), need_digest)?;
            out.push(StoredRollupRow {
                entity_id: s.entity_id.clone(),
                tags_hash: s.tags_hash.clone(),
                tags_json: s.tags_json.clone(),
                bucket_nano: rec.bucket_nano,
                count: b.count,
                loss_count: b.loss_count,
                sum: b.sum,
                sum_sq: b.sum_sq,
                min: b.min,
                max: b.max,
                first_val: b.first_val,
                first_ts: b.first_ts,
                last_val: b.last_val,
                last_ts: b.last_ts,
                digest: b.digest,
            });
        }
    }
    out.sort_by(|a, b| {
        a.bucket_nano
            .cmp(&b.bucket_nano)
            .then_with(|| a.entity_id.cmp(&b.entity_id))
            .then_with(|| a.tags_hash.cmp(&b.tags_hash))
    });
    Ok(out)
}

fn scan_rollup_record(r: &rusqlite::Row<'_>) -> Result<RollupRecord, rusqlite::Error> {
    Ok(RollupRecord {
        bucket_nano: r.get(0)?,
        count: r.get(1)?,
        loss_count: r.get(2)?,
        sum_bits: r.get::<_, f64>(3)?.to_bits(),
        sum_sq_bits: r.get::<_, f64>(4)?.to_bits(),
        min_bits: r.get::<_, f64>(5)?.to_bits(),
        max_bits: r.get::<_, f64>(6)?.to_bits(),
        first_bits: r.get::<_, f64>(7)?.to_bits(),
        first_ts: r.get(8)?,
        last_bits: r.get::<_, f64>(9)?.to_bits(),
        last_ts: r.get(10)?,
        digest: r.get::<_, Option<Vec<u8>>>(11)?.unwrap_or_default(),
        created_at: r.get(12)?,
    })
}

fn read_sqlite_rollup_record_tx(
    tx: &Transaction<'_>,
    t: &TableNames,
    sid: i64,
    resolution: i64,
    bucket_nano: i64,
    decode_digest: bool,
) -> Result<Option<RollupRecord>, String> {
    let existing_hot: Option<RollupRecord> = tx
        .query_row(
            &format!(
                "SELECT bucket_nano, count, loss_count, sum, sum_sq, min_val, max_val,
                        first_val, first_ts, last_val, last_ts, digest, created_at
                 FROM {} WHERE series_id = ?1 AND resolution_nano = ?2 AND bucket_nano = ?3",
                t.rollup_values
            ),
            params![sid, resolution, bucket_nano],
            scan_rollup_record,
        )
        .optional()
        .map_err(|e| e.to_string())?;
    if existing_hot.is_some() {
        return Ok(existing_hot);
    }

    // Also inspect overlapping sealed V9 rollup block so repeated compaction or late-arriving
    // samples merge into existing sealed buckets instead of overwriting them.
    let block_row = tx
        .query_row(
            &format!(
                "SELECT b.bucket_count, b.codec, b.checksum, b.payload,
                        b.digest_codec, b.digest_checksum, b.digest_payload,
                        a.codec, a.checksum, a.payload
                 FROM {} AS b LEFT JOIN {} AS a ON a.id = b.axis_id
                 WHERE b.series_id = ?1 AND b.resolution_nano = ?2
                   AND b.end_nano >= ?3 AND b.start_nano <= ?3
                 ORDER BY b.start_nano ASC LIMIT 1",
                t.rollup_blocks, t.rollup_axes
            ),
            params![sid, resolution, bucket_nano],
            |r| {
                Ok((
                    r.get::<_, i64>(0)? as usize,
                    r.get::<_, i32>(1)?,
                    r.get::<_, i64>(2)? as u32,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, i32>(4)?,
                    r.get::<_, i64>(5)? as u32,
                    r.get::<_, Option<Vec<u8>>>(6)?.unwrap_or_default(),
                    r.get::<_, Option<i32>>(7)?.unwrap_or(0),
                    r.get::<_, Option<i64>>(8)?.unwrap_or(0) as u32,
                    r.get::<_, Option<Vec<u8>>>(9)?.unwrap_or_default(),
                ))
            },
        )
        .optional()
        .map_err(|e| e.to_string())?;

    if let Some((cnt, codec, csum, payload, d_codec, d_csum, d_payload, a_codec, a_csum, a_payload)) =
        block_row
    {
        let records = decode_stored_rollup_block(
            codec,
            cnt,
            csum,
            &payload,
            a_codec,
            a_csum,
            &a_payload,
            d_codec,
            d_csum,
            &d_payload,
            decode_digest,
        )?;
        for rec in records {
            if rec.bucket_nano == bucket_nano {
                return Ok(Some(rec));
            }
        }
    }
    Ok(None)
}

fn latest_sqlite_v9_rollup_before(
    conn: &Connection,
    t: &TableNames,
    metric_name: &str,
    entity_id: &str,
    resolution: i64,
    before_nano: i64,
) -> Result<Option<Point>, String> {
    let series = matching_sqlite_series(conn, t, metric_name, entity_id, &BTreeMap::new())?;
    let mut best: Option<Point> = None;
    for s in series {
        let hot: Option<(f64, i64)> = conn
            .query_row(
                &format!(
                    "SELECT last_val, last_ts FROM {}
                     WHERE series_id = ?1 AND resolution_nano = ?2 AND last_ts < ?3
                     ORDER BY last_ts DESC LIMIT 1",
                    t.rollup_values
                ),
                params![s.id, resolution, before_nano],
                |r| Ok((r.get::<_, f64>(0)?, r.get::<_, i64>(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if let Some((val, ts)) = hot {
            let cand_ts = nano_to_dt(ts);
            if best.as_ref().map(|b| cand_ts > b.timestamp).unwrap_or(true) {
                let mut pt = Point::new(metric_name, entity_id, cand_ts, val);
                pt.tags = s.tags.clone();
                best = Some(pt);
            }
        }

        let mut bstmt = conn
            .prepare(&format!(
                "SELECT b.bucket_count, b.codec, b.checksum, b.payload,
                        a.codec, a.checksum, a.payload
                 FROM {} AS b LEFT JOIN {} AS a ON a.id = b.axis_id
                 WHERE b.series_id = ?1 AND b.resolution_nano = ?2 AND b.start_nano < ?3
                 ORDER BY b.start_nano DESC",
                t.rollup_blocks, t.rollup_axes
            ))
            .map_err(|e| e.to_string())?;
        let brows = bstmt
            .query_map(params![s.id, resolution, before_nano], |r| {
                Ok((
                    r.get::<_, i64>(0)? as usize,
                    r.get::<_, i32>(1)?,
                    r.get::<_, i64>(2)? as u32,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, Option<i32>>(4)?.unwrap_or(0),
                    r.get::<_, Option<i64>>(5)?.unwrap_or(0) as u32,
                    r.get::<_, Option<Vec<u8>>>(6)?.unwrap_or_default(),
                ))
            })
            .map_err(|e| e.to_string())?;
        'blocks: for row in brows {
            let (cnt, codec, csum, payload, a_codec, a_csum, a_payload) =
                row.map_err(|e| e.to_string())?;
            let records = decode_stored_rollup_block(
                codec, cnt, csum, &payload, a_codec, a_csum, &a_payload, 0, 0, &[], false,
            )?;
            for rec in records.into_iter().rev() {
                if rec.last_ts >= before_nano {
                    continue;
                }
                let cand_ts = nano_to_dt(rec.last_ts);
                if best.as_ref().map(|b| cand_ts > b.timestamp).unwrap_or(true) {
                    let mut pt = Point::new(
                        metric_name,
                        entity_id,
                        cand_ts,
                        f64::from_bits(rec.last_bits),
                    );
                    pt.tags = s.tags.clone();
                    best = Some(pt);
                }
                break 'blocks;
            }
        }
    }
    Ok(best)
}

fn sqlite_series_has_data_between(
    conn: &Connection,
    t: &TableNames,
    series_id: i64,
    lower: i64,
    upper: i64,
) -> Result<bool, String> {
    let hot_pt: i64 = conn
        .query_row(
            &format!(
                "SELECT EXISTS(SELECT 1 FROM {} WHERE series_id = ?1 AND ts_nano >= ?2 AND ts_nano <= ?3)",
                t.point_values
            ),
            params![series_id, lower, upper],
            |r| r.get(0),
        )
        .map_err(|e| e.to_string())?;
    if hot_pt != 0 {
        return Ok(true);
    }

    let hot_ru: i64 = conn
        .query_row(
            &format!(
                "SELECT EXISTS(SELECT 1 FROM {} WHERE series_id = ?1 AND bucket_nano >= ?2 AND bucket_nano <= ?3)",
                t.rollup_values
            ),
            params![series_id, lower, upper],
            |r| r.get(0),
        )
        .map_err(|e| e.to_string())?;
    if hot_ru != 0 {
        return Ok(true);
    }

    {
        let mut stmt = conn
            .prepare(&format!(
                "SELECT b.point_count, b.codec, b.checksum, b.payload,
                        a.codec, a.checksum, a.payload
                 FROM {} AS b LEFT JOIN {} AS a ON a.id = b.axis_id
                 WHERE b.series_id = ?1 AND b.end_nano >= ?2 AND b.start_nano <= ?3
                 ORDER BY b.start_nano ASC",
                t.point_blocks, t.point_axes
            ))
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![series_id, lower, upper], |r| {
                Ok((
                    r.get::<_, i64>(0)? as usize,
                    r.get::<_, i32>(1)?,
                    r.get::<_, i64>(2)? as u32,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, Option<i32>>(4)?.unwrap_or(0),
                    r.get::<_, Option<i64>>(5)?.unwrap_or(0) as u32,
                    r.get::<_, Option<Vec<u8>>>(6)?.unwrap_or_default(),
                ))
            })
            .map_err(|e| e.to_string())?;
        for row in rows {
            let (cnt, codec, csum, payload, a_codec, a_csum, a_payload) =
                row.map_err(|e| e.to_string())?;
            let pts = decode_stored_point_block(
                codec, cnt, csum, &payload, a_codec, a_csum, &a_payload,
            )?;
            if pts.iter().any(|p| p.timestamp >= lower && p.timestamp <= upper) {
                return Ok(true);
            }
        }
    }

    {
        let mut stmt = conn
            .prepare(&format!(
                "SELECT b.bucket_count, b.codec, b.checksum, b.payload,
                        a.codec, a.checksum, a.payload
                 FROM {} AS b LEFT JOIN {} AS a ON a.id = b.axis_id
                 WHERE b.series_id = ?1 AND b.end_nano >= ?2 AND b.start_nano <= ?3
                 ORDER BY b.start_nano ASC",
                t.rollup_blocks, t.rollup_axes
            ))
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![series_id, lower, upper], |r| {
                Ok((
                    r.get::<_, i64>(0)? as usize,
                    r.get::<_, i32>(1)?,
                    r.get::<_, i64>(2)? as u32,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, Option<i32>>(4)?.unwrap_or(0),
                    r.get::<_, Option<i64>>(5)?.unwrap_or(0) as u32,
                    r.get::<_, Option<Vec<u8>>>(6)?.unwrap_or_default(),
                ))
            })
            .map_err(|e| e.to_string())?;
        for row in rows {
            let (cnt, codec, csum, payload, a_codec, a_csum, a_payload) =
                row.map_err(|e| e.to_string())?;
            let recs = decode_stored_rollup_block(
                codec, cnt, csum, &payload, a_codec, a_csum, &a_payload, 0, 0, &[], false,
            )?;
            if recs
                .iter()
                .any(|r| r.bucket_nano >= lower && r.bucket_nano <= upper)
            {
                return Ok(true);
            }
        }
    }

    Ok(false)
}

fn merge_sqlite_rollups_tx(
    tx: &Transaction<'_>,
    t: &TableNames,
    metric_name: &str,
    resolution: i64,
    buckets: BTreeMap<(String, String, i64), RollupBucket>,
    now_nano: i64,
    replace_existing: bool,
) -> Result<usize, String> {
    let mut count = 0usize;
    for ((entity_id, tags_hash, bucket_nano), mut bucket) in buckets {
        let sid = ensure_series_id_tx(tx, t, metric_name, &entity_id, &tags_hash, &bucket.tags_json)?;
        if !replace_existing {
            if let Some(ex) = read_sqlite_rollup_record_tx(
                tx,
                t,
                sid,
                resolution,
                bucket_nano,
                bucket.digest.is_some(),
            )? {
                let mut ex_b = RollupBucket::from_record(
                    &ex,
                    tags_hash.clone(),
                    bucket.tags_json.clone(),
                    bucket.digest.is_some(),
                )?;
                ex_b.merge_stored(&mut bucket);
                bucket = ex_b;
            }
        }
        let rec = bucket.to_record(bucket_nano, now_nano);
        let digest_opt: Option<&[u8]> = if rec.digest.is_empty() {
            None
        } else {
            Some(rec.digest.as_slice())
        };
        tx.execute(
            &format!(
                "INSERT INTO {} (series_id, resolution_nano, bucket_nano, count, loss_count,
                    sum, sum_sq, min_val, max_val, first_val, first_ts, last_val, last_ts, digest, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
                 ON CONFLICT(series_id, resolution_nano, bucket_nano) DO UPDATE SET
                    count = excluded.count, loss_count = excluded.loss_count,
                    sum = excluded.sum, sum_sq = excluded.sum_sq,
                    min_val = excluded.min_val, max_val = excluded.max_val,
                    first_val = excluded.first_val, first_ts = excluded.first_ts,
                    last_val = excluded.last_val, last_ts = excluded.last_ts,
                    digest = excluded.digest, created_at = excluded.created_at",
                t.rollup_values
            ),
            params![
                sid,
                resolution,
                rec.bucket_nano,
                rec.count,
                rec.loss_count,
                f64::from_bits(rec.sum_bits),
                f64::from_bits(rec.sum_sq_bits),
                f64::from_bits(rec.min_bits),
                f64::from_bits(rec.max_bits),
                f64::from_bits(rec.first_bits),
                rec.first_ts,
                f64::from_bits(rec.last_bits),
                rec.last_ts,
                digest_opt,
                rec.created_at
            ],
        )
        .map_err(|e| e.to_string())?;
        count += 1;
    }
    Ok(count)
}

fn seal_sqlite_rollups_tx(
    tx: &Transaction<'_>,
    t: &TableNames,
    metric_filter: Option<&str>,
) -> Result<usize, String> {
    let groups: Vec<(i64, i64)> = match metric_filter {
        Some(m) => {
            let mut stmt = tx
                .prepare(&format!(
                    "SELECT DISTINCT r.series_id, r.resolution_nano
                     FROM {} r JOIN {} s ON s.id = r.series_id
                     WHERE s.metric_name = ?1 ORDER BY r.series_id, r.resolution_nano",
                    t.rollup_values, t.series
                ))
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![m], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
                .map_err(|e| e.to_string())?;
            rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
        }
        None => {
            let mut stmt = tx
                .prepare(&format!(
                    "SELECT DISTINCT series_id, resolution_nano FROM {} ORDER BY series_id, resolution_nano",
                    t.rollup_values
                ))
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
                .map_err(|e| e.to_string())?;
            rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
        }
    };

    let mut sealed = 0usize;
    for (sid, res) in groups {
        let mut by_bucket: BTreeMap<i64, RollupRecord> = BTreeMap::new();
        {
            let mut bstmt = tx
                .prepare(&format!(
                    "SELECT b.bucket_count, b.codec, b.checksum, b.payload,
                            b.digest_codec, b.digest_checksum, b.digest_payload,
                            a.codec, a.checksum, a.payload
                     FROM {} AS b LEFT JOIN {} AS a ON a.id = b.axis_id
                     WHERE b.series_id = ?1 AND b.resolution_nano = ?2 ORDER BY b.start_nano ASC",
                    t.rollup_blocks, t.rollup_axes
                ))
                .map_err(|e| e.to_string())?;
            let brows = bstmt
                .query_map(params![sid, res], |r| {
                    Ok((
                        r.get::<_, i64>(0)? as usize,
                        r.get::<_, i32>(1)?,
                        r.get::<_, i64>(2)? as u32,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, i32>(4)?,
                        r.get::<_, i64>(5)? as u32,
                        r.get::<_, Option<Vec<u8>>>(6)?.unwrap_or_default(),
                        r.get::<_, Option<i32>>(7)?.unwrap_or(0),
                        r.get::<_, Option<i64>>(8)?.unwrap_or(0) as u32,
                        r.get::<_, Option<Vec<u8>>>(9)?.unwrap_or_default(),
                    ))
                })
                .map_err(|e| e.to_string())?;
            for row in brows {
                let (cnt, codec, csum, payload, d_codec, d_csum, d_payload, a_codec, a_csum, a_payload) =
                    row.map_err(|e| e.to_string())?;
                for rec in decode_stored_rollup_block(
                    codec, cnt, csum, &payload, a_codec, a_csum, &a_payload, d_codec, d_csum,
                    &d_payload, true,
                )? {
                    by_bucket.insert(rec.bucket_nano, rec);
                }
            }
        }
        {
            let mut hstmt = tx
                .prepare(&format!(
                    "SELECT bucket_nano, count, loss_count, sum, sum_sq, min_val, max_val,
                            first_val, first_ts, last_val, last_ts, digest, created_at
                     FROM {} WHERE series_id = ?1 AND resolution_nano = ?2 ORDER BY bucket_nano ASC",
                    t.rollup_values
                ))
                .map_err(|e| e.to_string())?;
            let hrows = hstmt
                .query_map(params![sid, res], scan_rollup_record)
                .map_err(|e| e.to_string())?;
            for row in hrows {
                let rec = row.map_err(|e| e.to_string())?;
                by_bucket.insert(rec.bucket_nano, rec);
                sealed += 1;
            }
        }
        tx.execute(
            &format!(
                "DELETE FROM {} WHERE series_id = ?1 AND resolution_nano = ?2",
                t.rollup_blocks
            ),
            params![sid, res],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            &format!(
                "DELETE FROM {} WHERE series_id = ?1 AND resolution_nano = ?2",
                t.rollup_values
            ),
            params![sid, res],
        )
        .map_err(|e| e.to_string())?;
        write_sqlite_rollup_blocks_tx(tx, t, sid, res, by_bucket.into_values().collect())?;
    }
    Ok(sealed)
}

fn delete_sqlite_points_before_tx(
    tx: &Transaction<'_>,
    t: &TableNames,
    metric_name: &str,
    cutoff_nano: i64,
) -> Result<u64, String> {
    let series = matching_sqlite_series(tx, t, metric_name, "", &BTreeMap::new())?;
    let mut deleted = 0u64;
    for s in series {
        deleted += tx
            .execute(
                &format!(
                    "DELETE FROM {} WHERE series_id = ?1 AND ts_nano < ?2",
                    t.point_values
                ),
                params![s.id, cutoff_nano],
            )
            .map_err(|e| e.to_string())? as u64;
        // Completely expired blocks
        deleted += tx
            .execute(
                &format!(
                    "DELETE FROM {} WHERE series_id = ?1 AND end_nano < ?2",
                    t.point_blocks
                ),
                params![s.id, cutoff_nano],
            )
            .map_err(|e| e.to_string())? as u64;
        // Straddling blocks: rewrite keeping points >= cutoff_nano
        let straddling: Vec<(i64, usize, i32, u32, Vec<u8>, i32, u32, Vec<u8>)> = {
            let mut stmt = tx
                .prepare(&format!(
                    "SELECT b.start_nano, b.point_count, b.codec, b.checksum, b.payload,
                            a.codec, a.checksum, a.payload
                     FROM {} AS b LEFT JOIN {} AS a ON a.id = b.axis_id
                     WHERE b.series_id = ?1 AND b.start_nano < ?2 AND b.end_nano >= ?2",
                    t.point_blocks, t.point_axes
                ))
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![s.id, cutoff_nano], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)? as usize,
                        r.get::<_, i32>(2)?,
                        r.get::<_, i64>(3)? as u32,
                        r.get::<_, Vec<u8>>(4)?,
                        r.get::<_, Option<i32>>(5)?.unwrap_or(0),
                        r.get::<_, Option<i64>>(6)?.unwrap_or(0) as u32,
                        r.get::<_, Option<Vec<u8>>>(7)?.unwrap_or_default(),
                    ))
                })
                .map_err(|e| e.to_string())?;
            rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
        };
        for (b_start, cnt, codec, csum, payload, a_codec, a_csum, a_payload) in straddling {
            let pts = decode_stored_point_block(codec, cnt, csum, &payload, a_codec, a_csum, &a_payload)?;
            let kept: Vec<BlockPoint> = pts
                .into_iter()
                .filter(|p| p.timestamp >= cutoff_nano)
                .collect();
            deleted += (cnt - kept.len()) as u64;
            tx.execute(
                &format!(
                    "DELETE FROM {} WHERE series_id = ?1 AND start_nano = ?2",
                    t.point_blocks
                ),
                params![s.id, b_start],
            )
            .map_err(|e| e.to_string())?;
            write_sqlite_point_blocks_tx(tx, t, s.id, kept)?;
        }
    }
    Ok(deleted)
}

fn delete_sqlite_rollups_before_tx(
    tx: &Transaction<'_>,
    t: &TableNames,
    metric_name: &str,
    resolution_opt: Option<i64>,
    cutoff_nano: i64,
) -> Result<u64, String> {
    let series = matching_sqlite_series(tx, t, metric_name, "", &BTreeMap::new())?;
    let mut deleted = 0u64;
    for s in series {
        if let Some(res) = resolution_opt {
            deleted += tx
                .execute(
                    &format!(
                        "DELETE FROM {} WHERE series_id = ?1 AND resolution_nano = ?2 AND bucket_nano < ?3",
                        t.rollup_values
                    ),
                    params![s.id, res, cutoff_nano],
                )
                .map_err(|e| e.to_string())? as u64;
            deleted += tx
                .execute(
                    &format!(
                        "DELETE FROM {} WHERE series_id = ?1 AND resolution_nano = ?2 AND end_nano < ?3",
                        t.rollup_blocks
                    ),
                    params![s.id, res, cutoff_nano],
                )
                .map_err(|e| e.to_string())? as u64;
            rewrite_straddling_rollup_blocks_tx(tx, t, s.id, res, cutoff_nano, &mut deleted)?;
        } else {
            deleted += tx
                .execute(
                    &format!(
                        "DELETE FROM {} WHERE series_id = ?1 AND bucket_nano < ?2",
                        t.rollup_values
                    ),
                    params![s.id, cutoff_nano],
                )
                .map_err(|e| e.to_string())? as u64;
            deleted += tx
                .execute(
                    &format!(
                        "DELETE FROM {} WHERE series_id = ?1 AND end_nano < ?2",
                        t.rollup_blocks
                    ),
                    params![s.id, cutoff_nano],
                )
                .map_err(|e| e.to_string())? as u64;
            let resolutions: Vec<i64> = {
                let mut stmt = tx
                    .prepare(&format!(
                        "SELECT DISTINCT resolution_nano FROM {} WHERE series_id = ?1 AND start_nano < ?2 AND end_nano >= ?2",
                        t.rollup_blocks
                    ))
                    .map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map(params![s.id, cutoff_nano], |r| r.get::<_, i64>(0))
                    .map_err(|e| e.to_string())?;
                rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
            };
            for res in resolutions {
                rewrite_straddling_rollup_blocks_tx(tx, t, s.id, res, cutoff_nano, &mut deleted)?;
            }
        }
    }
    Ok(deleted)
}

fn rewrite_straddling_rollup_blocks_tx(
    tx: &Transaction<'_>,
    t: &TableNames,
    series_id: i64,
    resolution: i64,
    cutoff_nano: i64,
    deleted: &mut u64,
) -> Result<(), String> {
    let straddling: Vec<(i64, usize, i32, u32, Vec<u8>, i32, u32, Vec<u8>, i32, u32, Vec<u8>)> = {
        let mut stmt = tx
            .prepare(&format!(
                "SELECT b.start_nano, b.bucket_count, b.codec, b.checksum, b.payload,
                        b.digest_codec, b.digest_checksum, b.digest_payload,
                        a.codec, a.checksum, a.payload
                 FROM {} AS b LEFT JOIN {} AS a ON a.id = b.axis_id
                 WHERE b.series_id = ?1 AND b.resolution_nano = ?2 AND b.start_nano < ?3 AND b.end_nano >= ?3",
                t.rollup_blocks, t.rollup_axes
            ))
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![series_id, resolution, cutoff_nano], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)? as usize,
                    r.get::<_, i32>(2)?,
                    r.get::<_, i64>(3)? as u32,
                    r.get::<_, Vec<u8>>(4)?,
                    r.get::<_, i32>(5)?,
                    r.get::<_, i64>(6)? as u32,
                    r.get::<_, Option<Vec<u8>>>(7)?.unwrap_or_default(),
                    r.get::<_, Option<i32>>(8)?.unwrap_or(0),
                    r.get::<_, Option<i64>>(9)?.unwrap_or(0) as u32,
                    r.get::<_, Option<Vec<u8>>>(10)?.unwrap_or_default(),
                ))
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
    };
    for (b_start, cnt, codec, csum, payload, d_codec, d_csum, d_payload, a_codec, a_csum, a_payload) in
        straddling
    {
        let recs = decode_stored_rollup_block(
            codec, cnt, csum, &payload, a_codec, a_csum, &a_payload, d_codec, d_csum, &d_payload,
            true,
        )?;
        let kept: Vec<RollupRecord> = recs
            .into_iter()
            .filter(|r| r.bucket_nano >= cutoff_nano)
            .collect();
        *deleted += (cnt - kept.len()) as u64;
        tx.execute(
            &format!(
                "DELETE FROM {} WHERE series_id = ?1 AND resolution_nano = ?2 AND start_nano = ?3",
                t.rollup_blocks
            ),
            params![series_id, resolution, b_start],
        )
        .map_err(|e| e.to_string())?;
        write_sqlite_rollup_blocks_tx(tx, t, series_id, resolution, kept)?;
    }
    Ok(())
}

fn prune_unused_sqlite_series_tx(tx: &Transaction<'_>, t: &TableNames) -> Result<(), String> {
    tx.execute(
        &format!(
            "DELETE FROM {s}
             WHERE NOT EXISTS (SELECT 1 FROM {pv} WHERE series_id = {s}.id)
               AND NOT EXISTS (SELECT 1 FROM {pb} WHERE series_id = {s}.id)
               AND NOT EXISTS (SELECT 1 FROM {rv} WHERE series_id = {s}.id)
               AND NOT EXISTS (SELECT 1 FROM {rb} WHERE series_id = {s}.id)",
            s = t.series,
            pv = t.point_values,
            pb = t.point_blocks,
            rv = t.rollup_values,
            rb = t.rollup_blocks
        ),
        [],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

fn sqlite_checkpoint(conn: &Connection) -> Result<(), String> {
    let (busy, log_frames, checkpointed): (i64, i64, i64) = conn
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .map_err(|e| format!("metric: checkpoint sqlite WAL: {e}"))?;
    if busy != 0 {
        return Err(format!(
            "metric: checkpoint sqlite WAL: database is busy ({log_frames} log frames, {checkpointed} checkpointed)"
        ));
    }
    Ok(())
}

fn sqlite_files_at(path: &Path) -> Result<SqliteFileSizes, String> {
    let base = path.to_string_lossy();
    let mut sizes = SqliteFileSizes::default();
    for suffix in ["", "-wal", "-shm"] {
        let p = format!("{base}{suffix}");
        match fs::metadata(&p) {
            Ok(m) => match suffix {
                "" => sizes.database = m.len() as i64,
                "-wal" => sizes.wal = m.len() as i64,
                "-shm" => sizes.shm = m.len() as i64,
                _ => {}
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("metric: stat {p}: {e}")),
        }
    }
    Ok(sizes)
}

fn page_buckets(mut pts: Vec<AggregatePoint>, limit: usize, offset: usize) -> Vec<AggregatePoint> {
    if offset > 0 {
        if offset >= pts.len() {
            return Vec::new();
        }
        pts.drain(..offset);
    }
    if limit > 0 && pts.len() > limit {
        pts.truncate(limit);
    }
    pts
}

fn compute_exact_raw_agg(points: &[Point], agg: &Aggregation) -> f64 {
    if points.is_empty() {
        return 0.0;
    }
    if agg.is_ping_loss_internal() {
        let loss_pts: Vec<Point> = points
            .iter()
            .map(|p| {
                let mut q = p.clone();
                q.value = if p.value < 0.0 { 1.0 } else { 0.0 };
                q
            })
            .collect();
        let mapped = match agg {
            Aggregation::PingLossAvg => Aggregation::Avg,
            Aggregation::PingLossSum => Aggregation::Sum,
            Aggregation::PingLossMin => Aggregation::Min,
            Aggregation::PingLossMax => Aggregation::Max,
            Aggregation::PingLossFirst => Aggregation::First,
            Aggregation::PingLossLast => Aggregation::Last,
            Aggregation::PingLossStdDev => Aggregation::StdDev,
            Aggregation::PingLossRate => Aggregation::Rate,
            Aggregation::PingLossPercentile(s) => Aggregation::Percentile(s.clone()),
            other => other.clone(),
        };
        return compute_exact_raw_values(&loss_pts, &mapped);
    }
    if points[0].metric_name == SQLITE_MERGED_PING_LATENCY_METRIC
        && !matches!(
            agg,
            Aggregation::Count | Aggregation::First | Aggregation::Last | Aggregation::Rate
        )
    {
        let valid: Vec<Point> = points.iter().filter(|p| p.value >= 0.0).cloned().collect();
        return compute_exact_raw_values(&valid, agg);
    }
    compute_exact_raw_values(points, agg)
}

fn compute_exact_raw_values(points: &[Point], agg: &Aggregation) -> f64 {
    if points.is_empty() {
        return 0.0;
    }
    match agg {
        Aggregation::Avg => points.iter().map(|p| p.value).sum::<f64>() / (points.len() as f64),
        Aggregation::Sum => points.iter().map(|p| p.value).sum::<f64>(),
        Aggregation::Min => points
            .iter()
            .map(|p| p.value)
            .fold(f64::INFINITY, f64::min),
        Aggregation::Max => points
            .iter()
            .map(|p| p.value)
            .fold(f64::NEG_INFINITY, f64::max),
        Aggregation::Count => points.len() as f64,
        Aggregation::First => points[0].value,
        Aggregation::Last => points[points.len() - 1].value,
        Aggregation::Rate => {
            if points.len() < 2 {
                return 0.0;
            }
            let secs = (dt_to_nano(points[points.len() - 1].timestamp)
                - dt_to_nano(points[0].timestamp)) as f64
                / 1e9;
            if secs <= 0.0 {
                return 0.0;
            }
            let mut inc = 0.0;
            for w in points.windows(2) {
                let d = w[1].value - w[0].value;
                if d > 0.0 {
                    inc += d;
                }
            }
            inc / secs
        }
        Aggregation::StdDev => {
            let n = points.len() as f64;
            let mean = points.iter().map(|p| p.value).sum::<f64>() / n;
            let var = points
                .iter()
                .map(|p| {
                    let d = p.value - mean;
                    d * d
                })
                .sum::<f64>()
                / n;
            var.max(0.0).sqrt()
        }
        Aggregation::Percentile(_) => {
            let Some(frac) = agg.percentile_fraction() else {
                return 0.0;
            };
            let mut vals: Vec<f64> = points.iter().map(|p| p.value).collect();
            vals.sort_by(|a, b| a.total_cmp(b));
            percentile_sorted_values(&vals, frac)
        }
        _ => 0.0,
    }
}

fn percentile_sorted_values(vals: &[f64], frac: f64) -> f64 {
    if vals.is_empty() {
        return 0.0;
    }
    if vals.len() == 1 {
        return vals[0];
    }
    let pos = frac * ((vals.len() - 1) as f64);
    let lo = pos.floor() as usize;
    let hi = pos.ceil() as usize;
    if lo == hi {
        vals[lo]
    } else {
        let w = pos - lo as f64;
        vals[lo] * (1.0 - w) + vals[hi] * w
    }
}

fn ping_distribution_from_values(values: &[f64]) -> PingDistribution {
    if values.is_empty() {
        return PingDistribution::default();
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let n = sorted.len() as f64;
    let mut sum = 0.0;
    let mut sum_sq = 0.0;
    for &v in &sorted {
        sum += v;
        sum_sq += v * v;
    }
    let mean = sum / n;
    let var = (sum_sq / n - mean * mean).max(0.0);
    PingDistribution {
        p50: percentile_sorted_values(&sorted, 0.50),
        p99: percentile_sorted_values(&sorted, 0.99),
        stddev: var.sqrt(),
        ok: true,
    }
}
