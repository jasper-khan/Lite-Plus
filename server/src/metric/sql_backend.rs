use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::mysql::MySqlPoolOptions;
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection as _, MySqlPool, PgPool, Row};

use crate::metric::store::{obsolete_rollup_intervals, RollupBucket, HOUR_NANO};
use crate::metric::tdigest::TDigest;
use crate::metric::{
    align_rollup_retention_cutoff, decode_string_map, dt_to_nano, encode_string_map,
    floor_div_nano, nano_to_dt, sanitize_mysql_dsn, tags_fingerprint, Config, Definition, Driver,
    EntityTagValue, MetricType, Order, Point, Query, RollupPolicy,
    SQLITE_MERGED_PING_LATENCY_METRIC,
};

#[derive(Debug, Clone)]
pub struct TableNames {
    pub prefix: String,
    pub definitions: String,
    pub points: String,
    pub rollups: String,
    pub watermarks: String,
    pub series: String,
    pub point_values: String,
    pub point_blocks: String,
    pub point_axes: String,
    pub rollup_values: String,
    pub rollup_blocks: String,
    pub rollup_axes: String,
}

impl TableNames {
    pub fn new(prefix: &str) -> Self {
        Self {
            prefix: prefix.to_string(),
            definitions: format!("{prefix}definitions"),
            points: format!("{prefix}points"),
            rollups: format!("{prefix}rollups"),
            watermarks: format!("{prefix}compaction_watermarks"),
            series: format!("{prefix}series"),
            point_values: format!("{prefix}point_values"),
            point_blocks: format!("{prefix}point_blocks"),
            point_axes: format!("{prefix}point_axes"),
            rollup_values: format!("{prefix}rollup_values"),
            rollup_blocks: format!("{prefix}rollup_blocks"),
            rollup_axes: format!("{prefix}rollup_axes"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct StoredRollupRow {
    pub entity_id: String,
    pub tags_hash: String,
    pub tags_json: String,
    pub bucket_nano: i64,
    pub count: i64,
    pub loss_count: i64,
    pub sum: f64,
    pub sum_sq: f64,
    pub min: f64,
    pub max: f64,
    pub first_val: f64,
    pub first_ts: i64,
    pub last_val: f64,
    pub last_ts: i64,
    pub digest: Option<TDigest>,
}

pub enum ExternalPool {
    MySql(MySqlPool),
    Postgres(PgPool),
}

impl ExternalPool {
    pub async fn open(cfg: &Config, tables: &TableNames) -> Result<Self, String> {
        let max_conns = cfg.max_open_conns.max(1);
        let timeout = if cfg.connect_timeout.is_zero() {
            Duration::from_secs(10)
        } else {
            cfg.connect_timeout
        };
        let pool = match cfg.driver {
            Driver::MySQL => {
                let sanitized = sanitize_mysql_dsn(&cfg.dsn)?;
                let url = normalize_mysql_url(&sanitized)?;
                let p = MySqlPoolOptions::new()
                    .max_connections(max_conns)
                    .acquire_timeout(timeout)
                    .connect(&url)
                    .await
                    .map_err(|e| format!("connect mysql metric store: {e}"))?;
                sqlx::query("SELECT 1")
                    .execute(&p)
                    .await
                    .map_err(|e| format!("ping mysql metric store: {e}"))?;
                Self::MySql(p)
            }
            Driver::PostgreSQL => {
                let url = normalize_postgres_url(&cfg.dsn)?;
                let p = PgPoolOptions::new()
                    .max_connections(max_conns)
                    .acquire_timeout(timeout)
                    .connect(&url)
                    .await
                    .map_err(|e| format!("connect postgresql metric store: {e}"))?;
                sqlx::query("SELECT 1")
                    .execute(&p)
                    .await
                    .map_err(|e| format!("ping postgresql metric store: {e}"))?;
                Self::Postgres(p)
            }
            Driver::SQLite => return Err("external pool cannot open sqlite".to_string()),
        };

        if cfg.auto_migrate {
            pool.migrate(tables).await?;
        }
        Ok(pool)
    }

    pub async fn close(&self) {
        match self {
            Self::MySql(p) => p.close().await,
            Self::Postgres(p) => p.close().await,
        }
    }

    pub async fn ping(&self) -> Result<(), String> {
        match self {
            Self::MySql(p) => sqlx::query("SELECT 1")
                .execute(p)
                .await
                .map(|_| ())
                .map_err(|e| e.to_string()),
            Self::Postgres(p) => sqlx::query("SELECT 1")
                .execute(p)
                .await
                .map(|_| ())
                .map_err(|e| e.to_string()),
        }
    }

    pub async fn migrate(&self, t: &TableNames) -> Result<(), String> {
        match self {
            Self::MySql(p) => {
                let stmts = [
                    format!(
                        "CREATE TABLE IF NOT EXISTS {} (
                            name VARCHAR(191) PRIMARY KEY,
                            type VARCHAR(32) NOT NULL,
                            unit VARCHAR(64) NOT NULL DEFAULT '',
                            description TEXT NOT NULL,
                            retention_days INT NOT NULL DEFAULT 0,
                            metadata JSON NOT NULL,
                            created_at BIGINT NOT NULL,
                            updated_at BIGINT NOT NULL
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
                        t.definitions
                    ),
                    format!(
                        "CREATE TABLE IF NOT EXISTS {} (
                            id BIGINT AUTO_INCREMENT PRIMARY KEY,
                            metric_name VARCHAR(191) NOT NULL,
                            entity_id VARCHAR(191) NOT NULL,
                            tags_hash VARCHAR(64) NOT NULL,
                            ts_nano BIGINT NOT NULL,
                            value DOUBLE NOT NULL,
                            tags JSON NOT NULL,
                            labels JSON NOT NULL,
                            created_at BIGINT NOT NULL,
                            UNIQUE KEY uq_metric_entity_time (metric_name, entity_id, tags_hash, ts_nano),
                            INDEX idx_metric_entity_time (metric_name, entity_id, ts_nano),
                            INDEX idx_metric_time (metric_name, ts_nano),
                            INDEX idx_entity_time (entity_id, ts_nano)
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
                        t.points
                    ),
                    format!(
                        "CREATE TABLE IF NOT EXISTS {} (
                            id BIGINT AUTO_INCREMENT PRIMARY KEY,
                            metric_name VARCHAR(191) NOT NULL,
                            entity_id VARCHAR(191) NOT NULL,
                            tags_hash VARCHAR(64) NOT NULL,
                            tags JSON NOT NULL,
                            resolution_nano BIGINT NOT NULL,
                            bucket_nano BIGINT NOT NULL,
                            count BIGINT NOT NULL,
                            sum DOUBLE NOT NULL,
                            sum_sq DOUBLE NOT NULL,
                            min_val DOUBLE NOT NULL,
                            max_val DOUBLE NOT NULL,
                            first_val DOUBLE NOT NULL,
                            first_ts BIGINT NOT NULL,
                            last_val DOUBLE NOT NULL,
                            last_ts BIGINT NOT NULL,
                            digest LONGBLOB,
                            created_at BIGINT NOT NULL,
                            UNIQUE KEY uq_rollup (metric_name, entity_id, tags_hash, resolution_nano, bucket_nano),
                            INDEX idx_rollup_res_time (metric_name, resolution_nano, bucket_nano)
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
                        t.rollups
                    ),
                    format!(
                        "CREATE TABLE IF NOT EXISTS {} (
                            metric_name VARCHAR(191) PRIMARY KEY,
                            watermark_nano BIGINT NOT NULL,
                            updated_at BIGINT NOT NULL
                        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
                        t.watermarks
                    ),
                ];
                for s in stmts {
                    sqlx::query(&s)
                        .execute(p)
                        .await
                        .map_err(|e| format!("mysql metric migrate: {e}"))?;
                }
                Ok(())
            }
            Self::Postgres(p) => {
                let stmts = [
                    format!(
                        "CREATE TABLE IF NOT EXISTS {} (
                            name VARCHAR(191) PRIMARY KEY,
                            type VARCHAR(32) NOT NULL,
                            unit VARCHAR(64) NOT NULL DEFAULT '',
                            description TEXT NOT NULL DEFAULT '',
                            retention_days INTEGER NOT NULL DEFAULT 0,
                            metadata JSONB NOT NULL,
                            created_at BIGINT NOT NULL,
                            updated_at BIGINT NOT NULL
                        )",
                        t.definitions
                    ),
                    format!(
                        "CREATE TABLE IF NOT EXISTS {} (
                            id BIGSERIAL PRIMARY KEY,
                            metric_name VARCHAR(191) NOT NULL,
                            entity_id VARCHAR(191) NOT NULL,
                            tags_hash VARCHAR(64) NOT NULL,
                            ts_nano BIGINT NOT NULL,
                            value DOUBLE PRECISION NOT NULL,
                            tags JSONB NOT NULL,
                            labels JSONB NOT NULL,
                            created_at BIGINT NOT NULL,
                            UNIQUE(metric_name, entity_id, tags_hash, ts_nano)
                        )",
                        t.points
                    ),
                    format!(
                        "CREATE INDEX IF NOT EXISTS {}_points_metric_entity_time_idx ON {} (metric_name, entity_id, ts_nano)",
                        t.prefix, t.points
                    ),
                    format!(
                        "CREATE INDEX IF NOT EXISTS {}_points_metric_time_idx ON {} (metric_name, ts_nano)",
                        t.prefix, t.points
                    ),
                    format!(
                        "CREATE INDEX IF NOT EXISTS {}_points_entity_time_idx ON {} (entity_id, ts_nano)",
                        t.prefix, t.points
                    ),
                    format!(
                        "CREATE TABLE IF NOT EXISTS {} (
                            id BIGSERIAL PRIMARY KEY,
                            metric_name VARCHAR(191) NOT NULL,
                            entity_id VARCHAR(191) NOT NULL,
                            tags_hash VARCHAR(64) NOT NULL,
                            tags JSONB NOT NULL,
                            resolution_nano BIGINT NOT NULL,
                            bucket_nano BIGINT NOT NULL,
                            count BIGINT NOT NULL,
                            sum DOUBLE PRECISION NOT NULL,
                            sum_sq DOUBLE PRECISION NOT NULL,
                            min_val DOUBLE PRECISION NOT NULL,
                            max_val DOUBLE PRECISION NOT NULL,
                            first_val DOUBLE PRECISION NOT NULL,
                            first_ts BIGINT NOT NULL,
                            last_val DOUBLE PRECISION NOT NULL,
                            last_ts BIGINT NOT NULL,
                            digest BYTEA,
                            created_at BIGINT NOT NULL,
                            UNIQUE(metric_name, entity_id, tags_hash, resolution_nano, bucket_nano)
                        )",
                        t.rollups
                    ),
                    format!(
                        "CREATE INDEX IF NOT EXISTS {}_rollups_lookup_idx ON {} (metric_name, entity_id, tags_hash, resolution_nano, bucket_nano)",
                        t.prefix, t.rollups
                    ),
                    format!(
                        "CREATE INDEX IF NOT EXISTS {}_rollups_res_time_idx ON {} (metric_name, resolution_nano, bucket_nano)",
                        t.prefix, t.rollups
                    ),
                    format!(
                        "CREATE TABLE IF NOT EXISTS {} (
                            metric_name VARCHAR(191) PRIMARY KEY,
                            watermark_nano BIGINT NOT NULL,
                            updated_at BIGINT NOT NULL
                        )",
                        t.watermarks
                    ),
                ];
                for s in stmts {
                    sqlx::query(&s)
                        .execute(p)
                        .await
                        .map_err(|e| format!("postgresql metric migrate: {e}"))?;
                }
                Ok(())
            }
        }
    }

    pub async fn list_metrics(&self, t: &TableNames) -> Result<Vec<Definition>, String> {
        let sql = format!(
            "SELECT name, type, unit, description, retention_days, metadata, created_at, updated_at FROM {} ORDER BY name ASC",
            t.definitions
        );
        match self {
            Self::MySql(p) => {
                let rows = sqlx::query(&sql)
                    .fetch_all(p)
                    .await
                    .map_err(|e| e.to_string())?;
                let mut out = Vec::with_capacity(rows.len());
                for r in rows {
                    let meta_raw: serde_json::Value = r.try_get("metadata").unwrap_or_default();
                    let meta = decode_string_map(&meta_raw.to_string()).unwrap_or_default();
                    out.push(Definition {
                        name: r.try_get("name").map_err(|e| e.to_string())?,
                        r#type: MetricType::from_str_opt(
                            &r.try_get::<String, _>("type").unwrap_or_default(),
                        )
                        .unwrap_or(MetricType::Gauge),
                        unit: r.try_get("unit").unwrap_or_default(),
                        description: r.try_get("description").unwrap_or_default(),
                        retention_days: r.try_get("retention_days").unwrap_or(0),
                        metadata: meta,
                        created_at: nano_to_dt(r.try_get::<i64, _>("created_at").unwrap_or(0)),
                        updated_at: nano_to_dt(r.try_get::<i64, _>("updated_at").unwrap_or(0)),
                    });
                }
                Ok(out)
            }
            Self::Postgres(p) => {
                let rows = sqlx::query(&sql)
                    .fetch_all(p)
                    .await
                    .map_err(|e| e.to_string())?;
                let mut out = Vec::with_capacity(rows.len());
                for r in rows {
                    let meta_raw: serde_json::Value = r.try_get("metadata").unwrap_or_default();
                    let meta = decode_string_map(&meta_raw.to_string()).unwrap_or_default();
                    out.push(Definition {
                        name: r.try_get("name").map_err(|e| e.to_string())?,
                        r#type: MetricType::from_str_opt(
                            &r.try_get::<String, _>("type").unwrap_or_default(),
                        )
                        .unwrap_or(MetricType::Gauge),
                        unit: r.try_get("unit").unwrap_or_default(),
                        description: r.try_get("description").unwrap_or_default(),
                        retention_days: r.try_get("retention_days").unwrap_or(0),
                        metadata: meta,
                        created_at: nano_to_dt(r.try_get::<i64, _>("created_at").unwrap_or(0)),
                        updated_at: nano_to_dt(r.try_get::<i64, _>("updated_at").unwrap_or(0)),
                    });
                }
                Ok(out)
            }
        }
    }

    pub async fn upsert_metric(
        &self,
        t: &TableNames,
        def: &Definition,
        now_nano: i64,
    ) -> Result<(), String> {
        let meta = encode_string_map(&def.metadata);
        match self {
            Self::MySql(p) => {
                let sql = format!(
                    "INSERT INTO {} (name, type, unit, description, retention_days, metadata, created_at, updated_at)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                     ON DUPLICATE KEY UPDATE
                        type = VALUES(type), unit = VALUES(unit), description = VALUES(description),
                        retention_days = VALUES(retention_days), metadata = VALUES(metadata), updated_at = VALUES(updated_at)",
                    t.definitions
                );
                sqlx::query(&sql)
                    .bind(&def.name)
                    .bind(def.r#type.as_str())
                    .bind(&def.unit)
                    .bind(&def.description)
                    .bind(def.retention_days)
                    .bind(&meta)
                    .bind(now_nano)
                    .bind(now_nano)
                    .execute(p)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(())
            }
            Self::Postgres(p) => {
                let sql = format!(
                    "INSERT INTO {} (name, type, unit, description, retention_days, metadata, created_at, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8)
                     ON CONFLICT(name) DO UPDATE SET
                        type = EXCLUDED.type, unit = EXCLUDED.unit, description = EXCLUDED.description,
                        retention_days = EXCLUDED.retention_days, metadata = EXCLUDED.metadata, updated_at = EXCLUDED.updated_at",
                    t.definitions
                );
                sqlx::query(&sql)
                    .bind(&def.name)
                    .bind(def.r#type.as_str())
                    .bind(&def.unit)
                    .bind(&def.description)
                    .bind(def.retention_days)
                    .bind(&meta)
                    .bind(now_nano)
                    .bind(now_nano)
                    .execute(p)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(())
            }
        }
    }

    pub async fn write_batch(
        &self,
        t: &TableNames,
        points: &[Point],
        now_nano: i64,
    ) -> Result<(), String> {
        if points.is_empty() {
            return Ok(());
        }
        match self {
            Self::MySql(p) => {
                let mut tx = p.begin().await.map_err(|e| e.to_string())?;
                let sql = format!(
                    "INSERT INTO {} (metric_name, entity_id, tags_hash, ts_nano, value, tags, labels, created_at)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                     ON DUPLICATE KEY UPDATE
                        value = VALUES(value), tags = VALUES(tags), labels = VALUES(labels), created_at = VALUES(created_at)",
                    t.points
                );
                for pt in points {
                    let (th, tj) = tags_fingerprint(&pt.tags);
                    let lj = encode_string_map(&pt.labels);
                    let created = if pt.created_at > 0 { pt.created_at } else { now_nano };
                    sqlx::query(&sql)
                        .bind(&pt.metric_name)
                        .bind(&pt.entity_id)
                        .bind(&th)
                        .bind(dt_to_nano(pt.timestamp))
                        .bind(pt.value)
                        .bind(&tj)
                        .bind(&lj)
                        .bind(created)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| e.to_string())?;
                }
                tx.commit().await.map_err(|e| e.to_string())
            }
            Self::Postgres(p) => {
                let mut tx = p.begin().await.map_err(|e| e.to_string())?;
                let sql = format!(
                    "INSERT INTO {} (metric_name, entity_id, tags_hash, ts_nano, value, tags, labels, created_at)
                     VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8)
                     ON CONFLICT(metric_name, entity_id, tags_hash, ts_nano) DO UPDATE SET
                        value = EXCLUDED.value, tags = EXCLUDED.tags, labels = EXCLUDED.labels, created_at = EXCLUDED.created_at",
                    t.points
                );
                for pt in points {
                    let (th, tj) = tags_fingerprint(&pt.tags);
                    let lj = encode_string_map(&pt.labels);
                    let created = if pt.created_at > 0 { pt.created_at } else { now_nano };
                    sqlx::query(&sql)
                        .bind(&pt.metric_name)
                        .bind(&pt.entity_id)
                        .bind(&th)
                        .bind(dt_to_nano(pt.timestamp))
                        .bind(pt.value)
                        .bind(&tj)
                        .bind(&lj)
                        .bind(created)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| e.to_string())?;
                }
                tx.commit().await.map_err(|e| e.to_string())
            }
        }
    }

    pub async fn query_points(&self, t: &TableNames, q: &Query) -> Result<Vec<Point>, String> {
        let start_nano = dt_to_nano(q.start);
        let end_nano = dt_to_nano(q.end);
        let dir = match q.order {
            Order::Asc => "ASC",
            Order::Desc => "DESC",
        };
        let pts = match self {
            Self::MySql(p) => {
                let mut sql = format!(
                    "SELECT metric_name, entity_id, ts_nano, value, tags, labels, created_at
                     FROM {} WHERE metric_name = ? AND ts_nano >= ? AND ts_nano <= ?",
                    t.points
                );
                if !q.entity_id.trim().is_empty() {
                    sql.push_str(" AND entity_id = ?");
                }
                for k in q.tags.keys() {
                    let escaped = k.replace('\\', "\\\\").replace('"', "\\\"").replace('\'', "''");
                    sql.push_str(&format!(
                        " AND JSON_UNQUOTE(JSON_EXTRACT(tags, '$.\"{escaped}\"')) = ?"
                    ));
                }
                sql.push_str(&format!(" ORDER BY ts_nano {dir}, entity_id ASC"));
                if q.limit > 0 {
                    sql.push_str(" LIMIT ?");
                    if q.offset > 0 {
                        sql.push_str(" OFFSET ?");
                    }
                } else if q.offset > 0 {
                    sql.push_str(" LIMIT 18446744073709551615 OFFSET ?");
                }
                let mut query = sqlx::query(&sql)
                    .bind(&q.metric_name)
                    .bind(start_nano)
                    .bind(end_nano);
                if !q.entity_id.trim().is_empty() {
                    query = query.bind(&q.entity_id);
                }
                for v in q.tags.values() {
                    query = query.bind(v);
                }
                if q.limit > 0 {
                    query = query.bind(q.limit as u64);
                    if q.offset > 0 {
                        query = query.bind(q.offset as u64);
                    }
                } else if q.offset > 0 {
                    query = query.bind(q.offset as u64);
                }
                let rows = query.fetch_all(p).await.map_err(|e| e.to_string())?;
                let mut out = Vec::with_capacity(rows.len());
                for r in rows {
                    let tags_v: serde_json::Value = r.try_get("tags").unwrap_or_default();
                    let labels_v: serde_json::Value = r.try_get("labels").unwrap_or_default();
                    out.push(Point {
                        metric_name: r.try_get("metric_name").unwrap_or_default(),
                        entity_id: r.try_get("entity_id").unwrap_or_default(),
                        timestamp: nano_to_dt(r.try_get::<i64, _>("ts_nano").unwrap_or(0)),
                        value: r.try_get("value").unwrap_or(0.0),
                        tags: decode_string_map(&tags_v.to_string()).unwrap_or_default(),
                        labels: decode_string_map(&labels_v.to_string()).unwrap_or_default(),
                        created_at: r.try_get("created_at").unwrap_or(0),
                    });
                }
                out
            }
            Self::Postgres(p) => {
                let mut idx = 4usize;
                let mut sql = format!(
                    "SELECT metric_name, entity_id, ts_nano, value, tags, labels, created_at
                     FROM {} WHERE metric_name = $1 AND ts_nano >= $2 AND ts_nano <= $3",
                    t.points
                );
                if !q.entity_id.trim().is_empty() {
                    sql.push_str(&format!(" AND entity_id = ${idx}"));
                    idx += 1;
                }
                for k in q.tags.keys() {
                    let escaped = k.replace('\'', "''");
                    sql.push_str(&format!(" AND tags->>'{escaped}' = ${idx}"));
                    idx += 1;
                }
                sql.push_str(&format!(" ORDER BY ts_nano {dir}, entity_id ASC"));
                if q.limit > 0 {
                    sql.push_str(&format!(" LIMIT ${idx}"));
                    idx += 1;
                }
                if q.offset > 0 {
                    sql.push_str(&format!(" OFFSET ${idx}"));
                }
                let mut query = sqlx::query(&sql)
                    .bind(&q.metric_name)
                    .bind(start_nano)
                    .bind(end_nano);
                if !q.entity_id.trim().is_empty() {
                    query = query.bind(&q.entity_id);
                }
                for v in q.tags.values() {
                    query = query.bind(v);
                }
                if q.limit > 0 {
                    query = query.bind(q.limit as i64);
                }
                if q.offset > 0 {
                    query = query.bind(q.offset as i64);
                }
                let rows = query.fetch_all(p).await.map_err(|e| e.to_string())?;
                let mut out = Vec::with_capacity(rows.len());
                for r in rows {
                    let tags_v: serde_json::Value = r.try_get("tags").unwrap_or_default();
                    let labels_v: serde_json::Value = r.try_get("labels").unwrap_or_default();
                    out.push(Point {
                        metric_name: r.try_get("metric_name").unwrap_or_default(),
                        entity_id: r.try_get("entity_id").unwrap_or_default(),
                        timestamp: nano_to_dt(r.try_get::<i64, _>("ts_nano").unwrap_or(0)),
                        value: r.try_get("value").unwrap_or(0.0),
                        tags: decode_string_map(&tags_v.to_string()).unwrap_or_default(),
                        labels: decode_string_map(&labels_v.to_string()).unwrap_or_default(),
                        created_at: r.try_get("created_at").unwrap_or(0),
                    });
                }
                out
            }
        };
        Ok(pts)
    }

    pub async fn scan_rollups(
        &self,
        t: &TableNames,
        metric_name: &str,
        entity_id: &str,
        tags: &BTreeMap<String, String>,
        res_nano: i64,
        lower_bucket: i64,
        upper_bucket: i64,
        need_digest: bool,
    ) -> Result<Vec<StoredRollupRow>, String> {
        let cols = if need_digest {
            "entity_id, tags_hash, tags, bucket_nano, count, sum, sum_sq, min_val, max_val, first_val, first_ts, last_val, last_ts, digest"
        } else {
            "entity_id, tags_hash, tags, bucket_nano, count, sum, sum_sq, min_val, max_val, first_val, first_ts, last_val, last_ts"
        };
        let mut out = match self {
            Self::MySql(p) => {
                let mut sql = format!(
                    "SELECT {cols} FROM {} WHERE metric_name = ? AND resolution_nano = ? AND bucket_nano >= ? AND bucket_nano <= ?",
                    t.rollups
                );
                if !entity_id.trim().is_empty() {
                    sql.push_str(" AND entity_id = ?");
                }
                sql.push_str(" ORDER BY bucket_nano ASC");
                let mut q = sqlx::query(&sql)
                    .bind(metric_name)
                    .bind(res_nano)
                    .bind(lower_bucket)
                    .bind(upper_bucket);
                if !entity_id.trim().is_empty() {
                    q = q.bind(entity_id);
                }
                let rows = q.fetch_all(p).await.map_err(|e| e.to_string())?;
                let mut res = Vec::with_capacity(rows.len());
                for r in rows {
                    let tags_v: serde_json::Value = r.try_get("tags").unwrap_or_default();
                    let digest = if need_digest {
                        let blob: Option<Vec<u8>> = r.try_get("digest").unwrap_or(None);
                        match blob {
                            Some(b) if !b.is_empty() => Some(TDigest::decode(&b)?),
                            _ => None,
                        }
                    } else {
                        None
                    };
                    res.push(StoredRollupRow {
                        entity_id: r.try_get("entity_id").unwrap_or_default(),
                        tags_hash: r.try_get("tags_hash").unwrap_or_default(),
                        tags_json: tags_v.to_string(),
                        bucket_nano: r.try_get("bucket_nano").unwrap_or(0),
                        count: r.try_get("count").unwrap_or(0),
                        loss_count: 0,
                        sum: r.try_get("sum").unwrap_or(0.0),
                        sum_sq: r.try_get("sum_sq").unwrap_or(0.0),
                        min: r.try_get("min_val").unwrap_or(0.0),
                        max: r.try_get("max_val").unwrap_or(0.0),
                        first_val: r.try_get("first_val").unwrap_or(0.0),
                        first_ts: r.try_get("first_ts").unwrap_or(0),
                        last_val: r.try_get("last_val").unwrap_or(0.0),
                        last_ts: r.try_get("last_ts").unwrap_or(0),
                        digest,
                    });
                }
                res
            }
            Self::Postgres(p) => {
                let mut sql = format!(
                    "SELECT {cols} FROM {} WHERE metric_name = $1 AND resolution_nano = $2 AND bucket_nano >= $3 AND bucket_nano <= $4",
                    t.rollups
                );
                if !entity_id.trim().is_empty() {
                    sql.push_str(" AND entity_id = $5");
                }
                sql.push_str(" ORDER BY bucket_nano ASC");
                let mut q = sqlx::query(&sql)
                    .bind(metric_name)
                    .bind(res_nano)
                    .bind(lower_bucket)
                    .bind(upper_bucket);
                if !entity_id.trim().is_empty() {
                    q = q.bind(entity_id);
                }
                let rows = q.fetch_all(p).await.map_err(|e| e.to_string())?;
                let mut res = Vec::with_capacity(rows.len());
                for r in rows {
                    let tags_v: serde_json::Value = r.try_get("tags").unwrap_or_default();
                    let digest = if need_digest {
                        let blob: Option<Vec<u8>> = r.try_get("digest").unwrap_or(None);
                        match blob {
                            Some(b) if !b.is_empty() => Some(TDigest::decode(&b)?),
                            _ => None,
                        }
                    } else {
                        None
                    };
                    res.push(StoredRollupRow {
                        entity_id: r.try_get("entity_id").unwrap_or_default(),
                        tags_hash: r.try_get("tags_hash").unwrap_or_default(),
                        tags_json: tags_v.to_string(),
                        bucket_nano: r.try_get("bucket_nano").unwrap_or(0),
                        count: r.try_get("count").unwrap_or(0),
                        loss_count: 0,
                        sum: r.try_get("sum").unwrap_or(0.0),
                        sum_sq: r.try_get("sum_sq").unwrap_or(0.0),
                        min: r.try_get("min_val").unwrap_or(0.0),
                        max: r.try_get("max_val").unwrap_or(0.0),
                        first_val: r.try_get("first_val").unwrap_or(0.0),
                        first_ts: r.try_get("first_ts").unwrap_or(0),
                        last_val: r.try_get("last_val").unwrap_or(0.0),
                        last_ts: r.try_get("last_ts").unwrap_or(0),
                        digest,
                    });
                }
                res
            }
        };
        if !tags.is_empty() {
            out.retain(|row| {
                decode_string_map(&row.tags_json)
                    .map(|m| tags.iter().all(|(k, v)| m.get(k) == Some(v)))
                    .unwrap_or(false)
            });
        }
        Ok(out)
    }

    pub async fn latest_rollup_before(
        &self,
        t: &TableNames,
        metric_name: &str,
        entity_id: &str,
        res_nano: i64,
        before_nano: i64,
    ) -> Result<Option<Point>, String> {
        match self {
            Self::MySql(p) => {
                let row = sqlx::query(&format!(
                    "SELECT tags, last_val, last_ts FROM {}
                     WHERE metric_name = ? AND entity_id = ? AND resolution_nano = ? AND last_ts < ?
                     ORDER BY last_ts DESC LIMIT 1",
                    t.rollups
                ))
                .bind(metric_name)
                .bind(entity_id)
                .bind(res_nano)
                .bind(before_nano)
                .fetch_optional(p)
                .await
                .map_err(|e| e.to_string())?;
                if let Some(r) = row {
                    let tags_v: serde_json::Value = r.try_get("tags").unwrap_or_default();
                    let val: f64 = r.try_get("last_val").unwrap_or(0.0);
                    let ts: i64 = r.try_get("last_ts").unwrap_or(0);
                    let mut pt = Point::new(metric_name, entity_id, nano_to_dt(ts), val);
                    pt.tags = decode_string_map(&tags_v.to_string()).unwrap_or_default();
                    return Ok(Some(pt));
                }
                Ok(None)
            }
            Self::Postgres(p) => {
                let row = sqlx::query(&format!(
                    "SELECT tags, last_val, last_ts FROM {}
                     WHERE metric_name = $1 AND entity_id = $2 AND resolution_nano = $3 AND last_ts < $4
                     ORDER BY last_ts DESC LIMIT 1",
                    t.rollups
                ))
                .bind(metric_name)
                .bind(entity_id)
                .bind(res_nano)
                .bind(before_nano)
                .fetch_optional(p)
                .await
                .map_err(|e| e.to_string())?;
                if let Some(r) = row {
                    let tags_v: serde_json::Value = r.try_get("tags").unwrap_or_default();
                    let val: f64 = r.try_get("last_val").unwrap_or(0.0);
                    let ts: i64 = r.try_get("last_ts").unwrap_or(0);
                    let mut pt = Point::new(metric_name, entity_id, nano_to_dt(ts), val);
                    pt.tags = decode_string_map(&tags_v.to_string()).unwrap_or_default();
                    return Ok(Some(pt));
                }
                Ok(None)
            }
        }
    }

    /// Execute the entire external metric compaction (raw scan -> merge existing rollups ->
    /// direct ping 1h propagation -> raw delete & watermark -> tier handoff -> expiry) inside a
    /// single SERIALIZABLE transaction, retrying transient serialization/deadlock failures.
    pub async fn compact_metric_tx(
        &self,
        t: &TableNames,
        metric_name: &str,
        policy: &RollupPolicy,
        now: DateTime<Utc>,
        need_digest: bool,
    ) -> Result<usize, String> {
        const MAX_RETRIES: usize = 5;
        let mut last_err = String::new();
        for attempt in 0..MAX_RETRIES {
            match self
                .compact_metric_tx_once(t, metric_name, policy, now, need_digest)
                .await
            {
                Ok(n) => return Ok(n),
                Err(e) if is_serialization_error(&e) && attempt + 1 < MAX_RETRIES => {
                    last_err = e;
                    tokio::time::sleep(Duration::from_millis(20u64 << attempt)).await;
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err)
    }

    async fn compact_metric_tx_once(
        &self,
        t: &TableNames,
        metric_name: &str,
        policy: &RollupPolicy,
        now: DateTime<Utc>,
        need_digest: bool,
    ) -> Result<usize, String> {
        let comp = policy.compression();
        let now_nano = dt_to_nano(now);
        let finest = policy.tiers[0];
        let finest_nano = finest.interval.as_nanos() as i64;
        let sealed_cutoff_nano = floor_div_nano(now_nano, finest_nano);
        let raw_cutoff_nano = policy.raw_cutoff(now).map(dt_to_nano);
        let rollup_upper = raw_cutoff_nano.unwrap_or(sealed_cutoff_nano);
        let mut written = 0usize;

        match self {
            Self::MySql(p) => {
                let mut conn = p.acquire().await.map_err(|e| e.to_string())?;
                sqlx::query("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE")
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| e.to_string())?;
                let mut tx = conn.begin().await.map_err(|e| e.to_string())?;

                let prev_wm: Option<i64> = sqlx::query(&format!(
                    "SELECT watermark_nano FROM {} WHERE metric_name = ?",
                    t.watermarks
                ))
                .bind(metric_name)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| e.to_string())?
                .and_then(|r| r.try_get::<i64, _>(0).ok());

                let scan_lower = if raw_cutoff_nano.is_some() {
                    i64::MIN / 2
                } else {
                    prev_wm.unwrap_or(0).max(0)
                };

                if rollup_upper > scan_lower {
                    let rows = if raw_cutoff_nano.is_some() {
                        sqlx::query(&format!(
                            "SELECT entity_id, ts_nano, value, tags FROM {}
                             WHERE metric_name = ? AND ts_nano < ? ORDER BY ts_nano ASC",
                            t.points
                        ))
                        .bind(metric_name)
                        .bind(rollup_upper)
                        .fetch_all(&mut *tx)
                        .await
                        .map_err(|e| e.to_string())?
                    } else {
                        sqlx::query(&format!(
                            "SELECT entity_id, ts_nano, value, tags FROM {}
                             WHERE metric_name = ? AND ts_nano >= ? AND ts_nano < ? ORDER BY ts_nano ASC",
                            t.points
                        ))
                        .bind(metric_name)
                        .bind(scan_lower)
                        .bind(rollup_upper)
                        .fetch_all(&mut *tx)
                        .await
                        .map_err(|e| e.to_string())?
                    };

                    if !rows.is_empty() {
                        let mut buckets: BTreeMap<(String, String, i64), RollupBucket> =
                            BTreeMap::new();
                        for r in rows {
                            let eid: String = r.try_get("entity_id").unwrap_or_default();
                            let ts: i64 = r.try_get("ts_nano").unwrap_or(0);
                            let val: f64 = r.try_get("value").unwrap_or(0.0);
                            let tags_v: serde_json::Value = r.try_get("tags").unwrap_or_default();
                            let tags_map = decode_string_map(&tags_v.to_string()).unwrap_or_default();
                            let (th, tj) = tags_fingerprint(&tags_map);
                            let bkt = floor_div_nano(ts, finest_nano);
                            let entry = buckets.entry((eid, th.clone(), bkt)).or_insert_with(|| {
                                let mut b = RollupBucket::new(comp, need_digest);
                                b.tags_hash = th;
                                b.tags_json = tj;
                                b
                            });
                            entry.add_metric_point(metric_name, val, ts);
                        }
                        normalize_external_ping_buckets(metric_name, &mut buckets);
                        let ping_hours = build_ping_hour_buckets(
                            metric_name,
                            finest_nano,
                            comp,
                            &buckets,
                        );
                        written += mysql_merge_rollups_tx(
                            &mut tx,
                            t,
                            metric_name,
                            finest_nano,
                            buckets,
                            now_nano,
                            need_digest,
                            false,
                        )
                        .await?;
                        if let Some(hmap) = ping_hours {
                            mysql_merge_rollups_tx(
                                &mut tx,
                                t,
                                metric_name,
                                HOUR_NANO,
                                hmap,
                                now_nano,
                                need_digest,
                                false,
                            )
                            .await?;
                        }
                    }

                    if let Some(rc) = raw_cutoff_nano {
                        sqlx::query(&format!(
                            "DELETE FROM {} WHERE metric_name = ? AND ts_nano < ?",
                            t.points
                        ))
                        .bind(metric_name)
                        .bind(rc)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| e.to_string())?;
                        mysql_set_watermark_tx(&mut tx, t, metric_name, rc, now_nano).await?;
                    } else {
                        mysql_set_watermark_tx(&mut tx, t, metric_name, rollup_upper, now_nano)
                            .await?;
                    }
                }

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
                    let fine_rows = mysql_scan_rollups_tx(
                        &mut tx,
                        t,
                        metric_name,
                        fine_nano,
                        upper,
                        need_digest,
                    )
                    .await?;
                    if !fine_rows.is_empty() {
                        let cmap = fold_rollups_to_coarse(fine_rows, coarse_nano, comp);
                        let replace_existing = metric_name == SQLITE_MERGED_PING_LATENCY_METRIC
                            && coarse_nano == HOUR_NANO;
                        written += mysql_merge_rollups_tx(
                            &mut tx,
                            t,
                            metric_name,
                            coarse_nano,
                            cmap,
                            now_nano,
                            need_digest,
                            replace_existing,
                        )
                        .await?;
                        sqlx::query(&format!(
                            "DELETE FROM {} WHERE metric_name = ? AND resolution_nano = ? AND bucket_nano < ?",
                            t.rollups
                        ))
                        .bind(metric_name)
                        .bind(fine_nano)
                        .bind(upper)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| e.to_string())?;
                    }
                }

                if let Some(last) = policy.tiers.last() {
                    let cutoff = align_rollup_retention_cutoff(
                        now - chrono::Duration::from_std(last.retention).unwrap_or_default(),
                        last.interval,
                    );
                    sqlx::query(&format!(
                        "DELETE FROM {} WHERE metric_name = ? AND resolution_nano = ? AND bucket_nano < ?",
                        t.rollups
                    ))
                    .bind(metric_name)
                    .bind(last.interval.as_nanos() as i64)
                    .bind(dt_to_nano(cutoff))
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| e.to_string())?;
                }
                if metric_name == SQLITE_MERGED_PING_LATENCY_METRIC
                    && !policy
                        .tiers
                        .iter()
                        .any(|ti| ti.interval == Duration::from_secs(3600))
                {
                    let cutoff = align_rollup_retention_cutoff(
                        now - chrono::Duration::from_std(policy.tiers[0].retention)
                            .unwrap_or_default(),
                        Duration::from_secs(3600),
                    );
                    sqlx::query(&format!(
                        "DELETE FROM {} WHERE metric_name = ? AND resolution_nano = ? AND bucket_nano < ?",
                        t.rollups
                    ))
                    .bind(metric_name)
                    .bind(HOUR_NANO)
                    .bind(dt_to_nano(cutoff))
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| e.to_string())?;
                }
                let active_res: HashSet<i64> = policy
                    .tiers
                    .iter()
                    .map(|ti| ti.interval.as_nanos() as i64)
                    .collect();
                let res_rows = sqlx::query(&format!(
                    "SELECT DISTINCT resolution_nano FROM {} WHERE metric_name = ?",
                    t.rollups
                ))
                .bind(metric_name)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| e.to_string())?;
                let obs_durations: Vec<Duration> = res_rows
                    .into_iter()
                    .filter_map(|r| r.try_get::<i64, _>(0).ok())
                    .filter(|r| *r > 0 && !active_res.contains(r))
                    .map(|r| Duration::from_nanos(r as u64))
                    .collect();
                for obs in obsolete_rollup_intervals(metric_name, obs_durations) {
                    sqlx::query(&format!(
                        "DELETE FROM {} WHERE metric_name = ? AND resolution_nano = ?",
                        t.rollups
                    ))
                    .bind(metric_name)
                    .bind(obs.as_nanos() as i64)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| e.to_string())?;
                }

                tx.commit().await.map_err(|e| e.to_string())?;
            }
            Self::Postgres(p) => {
                let mut tx = p.begin().await.map_err(|e| e.to_string())?;
                sqlx::query("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE")
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| e.to_string())?;

                let prev_wm: Option<i64> = sqlx::query(&format!(
                    "SELECT watermark_nano FROM {} WHERE metric_name = $1",
                    t.watermarks
                ))
                .bind(metric_name)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| e.to_string())?
                .and_then(|r| r.try_get::<i64, _>(0).ok());

                let scan_lower = if raw_cutoff_nano.is_some() {
                    i64::MIN / 2
                } else {
                    prev_wm.unwrap_or(0).max(0)
                };

                if rollup_upper > scan_lower {
                    let rows = if raw_cutoff_nano.is_some() {
                        sqlx::query(&format!(
                            "SELECT entity_id, ts_nano, value, tags FROM {}
                             WHERE metric_name = $1 AND ts_nano < $2 ORDER BY ts_nano ASC",
                            t.points
                        ))
                        .bind(metric_name)
                        .bind(rollup_upper)
                        .fetch_all(&mut *tx)
                        .await
                        .map_err(|e| e.to_string())?
                    } else {
                        sqlx::query(&format!(
                            "SELECT entity_id, ts_nano, value, tags FROM {}
                             WHERE metric_name = $1 AND ts_nano >= $2 AND ts_nano < $3 ORDER BY ts_nano ASC",
                            t.points
                        ))
                        .bind(metric_name)
                        .bind(scan_lower)
                        .bind(rollup_upper)
                        .fetch_all(&mut *tx)
                        .await
                        .map_err(|e| e.to_string())?
                    };

                    if !rows.is_empty() {
                        let mut buckets: BTreeMap<(String, String, i64), RollupBucket> =
                            BTreeMap::new();
                        for r in rows {
                            let eid: String = r.try_get("entity_id").unwrap_or_default();
                            let ts: i64 = r.try_get("ts_nano").unwrap_or(0);
                            let val: f64 = r.try_get("value").unwrap_or(0.0);
                            let tags_v: serde_json::Value = r.try_get("tags").unwrap_or_default();
                            let tags_map = decode_string_map(&tags_v.to_string()).unwrap_or_default();
                            let (th, tj) = tags_fingerprint(&tags_map);
                            let bkt = floor_div_nano(ts, finest_nano);
                            let entry = buckets.entry((eid, th.clone(), bkt)).or_insert_with(|| {
                                let mut b = RollupBucket::new(comp, need_digest);
                                b.tags_hash = th;
                                b.tags_json = tj;
                                b
                            });
                            entry.add_metric_point(metric_name, val, ts);
                        }
                        normalize_external_ping_buckets(metric_name, &mut buckets);
                        let ping_hours = build_ping_hour_buckets(
                            metric_name,
                            finest_nano,
                            comp,
                            &buckets,
                        );
                        written += pg_merge_rollups_tx(
                            &mut tx,
                            t,
                            metric_name,
                            finest_nano,
                            buckets,
                            now_nano,
                            need_digest,
                            false,
                        )
                        .await?;
                        if let Some(hmap) = ping_hours {
                            pg_merge_rollups_tx(
                                &mut tx,
                                t,
                                metric_name,
                                HOUR_NANO,
                                hmap,
                                now_nano,
                                need_digest,
                                false,
                            )
                            .await?;
                        }
                    }

                    if let Some(rc) = raw_cutoff_nano {
                        sqlx::query(&format!(
                            "DELETE FROM {} WHERE metric_name = $1 AND ts_nano < $2",
                            t.points
                        ))
                        .bind(metric_name)
                        .bind(rc)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| e.to_string())?;
                        pg_set_watermark_tx(&mut tx, t, metric_name, rc, now_nano).await?;
                    } else {
                        pg_set_watermark_tx(&mut tx, t, metric_name, rollup_upper, now_nano)
                            .await?;
                    }
                }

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
                    let fine_rows = pg_scan_rollups_tx(
                        &mut tx,
                        t,
                        metric_name,
                        fine_nano,
                        upper,
                        need_digest,
                    )
                    .await?;
                    if !fine_rows.is_empty() {
                        let cmap = fold_rollups_to_coarse(fine_rows, coarse_nano, comp);
                        let replace_existing = metric_name == SQLITE_MERGED_PING_LATENCY_METRIC
                            && coarse_nano == HOUR_NANO;
                        written += pg_merge_rollups_tx(
                            &mut tx,
                            t,
                            metric_name,
                            coarse_nano,
                            cmap,
                            now_nano,
                            need_digest,
                            replace_existing,
                        )
                        .await?;
                        sqlx::query(&format!(
                            "DELETE FROM {} WHERE metric_name = $1 AND resolution_nano = $2 AND bucket_nano < $3",
                            t.rollups
                        ))
                        .bind(metric_name)
                        .bind(fine_nano)
                        .bind(upper)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| e.to_string())?;
                    }
                }

                if let Some(last) = policy.tiers.last() {
                    let cutoff = align_rollup_retention_cutoff(
                        now - chrono::Duration::from_std(last.retention).unwrap_or_default(),
                        last.interval,
                    );
                    sqlx::query(&format!(
                        "DELETE FROM {} WHERE metric_name = $1 AND resolution_nano = $2 AND bucket_nano < $3",
                        t.rollups
                    ))
                    .bind(metric_name)
                    .bind(last.interval.as_nanos() as i64)
                    .bind(dt_to_nano(cutoff))
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| e.to_string())?;
                }
                if metric_name == SQLITE_MERGED_PING_LATENCY_METRIC
                    && !policy
                        .tiers
                        .iter()
                        .any(|ti| ti.interval == Duration::from_secs(3600))
                {
                    let cutoff = align_rollup_retention_cutoff(
                        now - chrono::Duration::from_std(policy.tiers[0].retention)
                            .unwrap_or_default(),
                        Duration::from_secs(3600),
                    );
                    sqlx::query(&format!(
                        "DELETE FROM {} WHERE metric_name = $1 AND resolution_nano = $2 AND bucket_nano < $3",
                        t.rollups
                    ))
                    .bind(metric_name)
                    .bind(HOUR_NANO)
                    .bind(dt_to_nano(cutoff))
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| e.to_string())?;
                }
                let active_res: HashSet<i64> = policy
                    .tiers
                    .iter()
                    .map(|ti| ti.interval.as_nanos() as i64)
                    .collect();
                let res_rows = sqlx::query(&format!(
                    "SELECT DISTINCT resolution_nano FROM {} WHERE metric_name = $1",
                    t.rollups
                ))
                .bind(metric_name)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| e.to_string())?;
                let obs_durations: Vec<Duration> = res_rows
                    .into_iter()
                    .filter_map(|r| r.try_get::<i64, _>(0).ok())
                    .filter(|r| *r > 0 && !active_res.contains(r))
                    .map(|r| Duration::from_nanos(r as u64))
                    .collect();
                for obs in obsolete_rollup_intervals(metric_name, obs_durations) {
                    sqlx::query(&format!(
                        "DELETE FROM {} WHERE metric_name = $1 AND resolution_nano = $2",
                        t.rollups
                    ))
                    .bind(metric_name)
                    .bind(obs.as_nanos() as i64)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| e.to_string())?;
                }

                tx.commit().await.map_err(|e| e.to_string())?;
            }
        }
        Ok(written)
    }

    pub async fn upsert_rollups(
        &self,
        t: &TableNames,
        metric_name: &str,
        res_nano: i64,
        rows: &[StoredRollupRow],
        now_nano: i64,
    ) -> Result<(), String> {
        if rows.is_empty() {
            return Ok(());
        }
        match self {
            Self::MySql(p) => {
                let mut tx = p.begin().await.map_err(|e| e.to_string())?;
                let sql = format!(
                    "INSERT INTO {} (metric_name, entity_id, tags_hash, tags, resolution_nano, bucket_nano,
                        count, sum, sum_sq, min_val, max_val, first_val, first_ts, last_val, last_ts, digest, created_at)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                     ON DUPLICATE KEY UPDATE
                        tags = VALUES(tags), count = VALUES(count), sum = VALUES(sum), sum_sq = VALUES(sum_sq),
                        min_val = VALUES(min_val), max_val = VALUES(max_val), first_val = VALUES(first_val),
                        first_ts = VALUES(first_ts), last_val = VALUES(last_val), last_ts = VALUES(last_ts),
                        digest = VALUES(digest), created_at = VALUES(created_at)",
                    t.rollups
                );
                for r in rows {
                    let digest_bytes = r.digest.clone().map(|mut d| d.encode());
                    sqlx::query(&sql)
                        .bind(metric_name)
                        .bind(&r.entity_id)
                        .bind(&r.tags_hash)
                        .bind(&r.tags_json)
                        .bind(res_nano)
                        .bind(r.bucket_nano)
                        .bind(r.count)
                        .bind(r.sum)
                        .bind(r.sum_sq)
                        .bind(r.min)
                        .bind(r.max)
                        .bind(r.first_val)
                        .bind(r.first_ts)
                        .bind(r.last_val)
                        .bind(r.last_ts)
                        .bind(digest_bytes)
                        .bind(now_nano)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| e.to_string())?;
                }
                tx.commit().await.map_err(|e| e.to_string())
            }
            Self::Postgres(p) => {
                let mut tx = p.begin().await.map_err(|e| e.to_string())?;
                let sql = format!(
                    "INSERT INTO {} (metric_name, entity_id, tags_hash, tags, resolution_nano, bucket_nano,
                        count, sum, sum_sq, min_val, max_val, first_val, first_ts, last_val, last_ts, digest, created_at)
                     VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
                     ON CONFLICT(metric_name, entity_id, tags_hash, resolution_nano, bucket_nano) DO UPDATE SET
                        tags = EXCLUDED.tags, count = EXCLUDED.count, sum = EXCLUDED.sum, sum_sq = EXCLUDED.sum_sq,
                        min_val = EXCLUDED.min_val, max_val = EXCLUDED.max_val, first_val = EXCLUDED.first_val,
                        first_ts = EXCLUDED.first_ts, last_val = EXCLUDED.last_val, last_ts = EXCLUDED.last_ts,
                        digest = EXCLUDED.digest, created_at = EXCLUDED.created_at",
                    t.rollups
                );
                for r in rows {
                    let digest_bytes = r.digest.clone().map(|mut d| d.encode());
                    sqlx::query(&sql)
                        .bind(metric_name)
                        .bind(&r.entity_id)
                        .bind(&r.tags_hash)
                        .bind(&r.tags_json)
                        .bind(res_nano)
                        .bind(r.bucket_nano)
                        .bind(r.count)
                        .bind(r.sum)
                        .bind(r.sum_sq)
                        .bind(r.min)
                        .bind(r.max)
                        .bind(r.first_val)
                        .bind(r.first_ts)
                        .bind(r.last_val)
                        .bind(r.last_ts)
                        .bind(digest_bytes)
                        .bind(now_nano)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| e.to_string())?;
                }
                tx.commit().await.map_err(|e| e.to_string())
            }
        }
    }

    pub async fn get_watermark(&self, t: &TableNames, metric_name: &str) -> Result<Option<i64>, String> {
        match self {
            Self::MySql(p) => {
                let row = sqlx::query(&format!(
                    "SELECT watermark_nano FROM {} WHERE metric_name = ?",
                    t.watermarks
                ))
                .bind(metric_name)
                .fetch_optional(p)
                .await
                .map_err(|e| e.to_string())?;
                Ok(row.and_then(|r| r.try_get::<i64, _>(0).ok()))
            }
            Self::Postgres(p) => {
                let row = sqlx::query(&format!(
                    "SELECT watermark_nano FROM {} WHERE metric_name = $1",
                    t.watermarks
                ))
                .bind(metric_name)
                .fetch_optional(p)
                .await
                .map_err(|e| e.to_string())?;
                Ok(row.and_then(|r| r.try_get::<i64, _>(0).ok()))
            }
        }
    }

    pub async fn set_watermark(
        &self,
        t: &TableNames,
        metric_name: &str,
        watermark_nano: i64,
        now_nano: i64,
    ) -> Result<(), String> {
        match self {
            Self::MySql(p) => {
                sqlx::query(&format!(
                    "INSERT INTO {} (metric_name, watermark_nano, updated_at) VALUES (?, ?, ?)
                     ON DUPLICATE KEY UPDATE watermark_nano = VALUES(watermark_nano), updated_at = VALUES(updated_at)",
                    t.watermarks
                ))
                .bind(metric_name)
                .bind(watermark_nano)
                .bind(now_nano)
                .execute(p)
                .await
                .map_err(|e| e.to_string())?;
                Ok(())
            }
            Self::Postgres(p) => {
                sqlx::query(&format!(
                    "INSERT INTO {} (metric_name, watermark_nano, updated_at) VALUES ($1, $2, $3)
                     ON CONFLICT(metric_name) DO UPDATE SET watermark_nano = EXCLUDED.watermark_nano, updated_at = EXCLUDED.updated_at",
                    t.watermarks
                ))
                .bind(metric_name)
                .bind(watermark_nano)
                .bind(now_nano)
                .execute(p)
                .await
                .map_err(|e| e.to_string())?;
                Ok(())
            }
        }
    }

    pub async fn delete_before(
        &self,
        t: &TableNames,
        metric_name: &str,
        cutoff_nano: i64,
        delete_rollups: bool,
        resolution_filter: Option<i64>,
    ) -> Result<u64, String> {
        let mut total = 0u64;
        match self {
            Self::MySql(p) => {
                if resolution_filter.is_none() {
                    let r = sqlx::query(&format!(
                        "DELETE FROM {} WHERE metric_name = ? AND ts_nano < ?",
                        t.points
                    ))
                    .bind(metric_name)
                    .bind(cutoff_nano)
                    .execute(p)
                    .await
                    .map_err(|e| e.to_string())?;
                    total += r.rows_affected();
                }
                if delete_rollups {
                    let r = if let Some(res) = resolution_filter {
                        sqlx::query(&format!(
                            "DELETE FROM {} WHERE metric_name = ? AND resolution_nano = ? AND bucket_nano < ?",
                            t.rollups
                        ))
                        .bind(metric_name)
                        .bind(res)
                        .bind(cutoff_nano)
                        .execute(p)
                        .await
                        .map_err(|e| e.to_string())?
                    } else {
                        sqlx::query(&format!(
                            "DELETE FROM {} WHERE metric_name = ? AND bucket_nano < ?",
                            t.rollups
                        ))
                        .bind(metric_name)
                        .bind(cutoff_nano)
                        .execute(p)
                        .await
                        .map_err(|e| e.to_string())?
                    };
                    total += r.rows_affected();
                }
            }
            Self::Postgres(p) => {
                if resolution_filter.is_none() {
                    let r = sqlx::query(&format!(
                        "DELETE FROM {} WHERE metric_name = $1 AND ts_nano < $2",
                        t.points
                    ))
                    .bind(metric_name)
                    .bind(cutoff_nano)
                    .execute(p)
                    .await
                    .map_err(|e| e.to_string())?;
                    total += r.rows_affected();
                }
                if delete_rollups {
                    let r = if let Some(res) = resolution_filter {
                        sqlx::query(&format!(
                            "DELETE FROM {} WHERE metric_name = $1 AND resolution_nano = $2 AND bucket_nano < $3",
                            t.rollups
                        ))
                        .bind(metric_name)
                        .bind(res)
                        .bind(cutoff_nano)
                        .execute(p)
                        .await
                        .map_err(|e| e.to_string())?
                    } else {
                        sqlx::query(&format!(
                            "DELETE FROM {} WHERE metric_name = $1 AND bucket_nano < $2",
                            t.rollups
                        ))
                        .bind(metric_name)
                        .bind(cutoff_nano)
                        .execute(p)
                        .await
                        .map_err(|e| e.to_string())?
                    };
                    total += r.rows_affected();
                }
            }
        }
        Ok(total)
    }

    pub async fn delete_entity(&self, t: &TableNames, entity_id: &str) -> Result<u64, String> {
        match self {
            Self::MySql(p) => {
                let mut tx = p.begin().await.map_err(|e| e.to_string())?;
                let r1 = sqlx::query(&format!("DELETE FROM {} WHERE entity_id = ?", t.points))
                    .bind(entity_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| e.to_string())?;
                let r2 = sqlx::query(&format!("DELETE FROM {} WHERE entity_id = ?", t.rollups))
                    .bind(entity_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| e.to_string())?;
                tx.commit().await.map_err(|e| e.to_string())?;
                Ok(r1.rows_affected() + r2.rows_affected())
            }
            Self::Postgres(p) => {
                let mut tx = p.begin().await.map_err(|e| e.to_string())?;
                let r1 = sqlx::query(&format!("DELETE FROM {} WHERE entity_id = $1", t.points))
                    .bind(entity_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| e.to_string())?;
                let r2 = sqlx::query(&format!("DELETE FROM {} WHERE entity_id = $1", t.rollups))
                    .bind(entity_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| e.to_string())?;
                tx.commit().await.map_err(|e| e.to_string())?;
                Ok(r1.rows_affected() + r2.rows_affected())
            }
        }
    }

    pub async fn delete_series(&self, t: &TableNames, q: &Query) -> Result<u64, String> {
        let metric_wide = q.entity_id.trim().is_empty() && q.tags.is_empty();
        let mut total = 0u64;
        match self {
            Self::MySql(p) => {
                let mut tx = p.begin().await.map_err(|e| e.to_string())?;
                for table in [&t.points, &t.rollups] {
                    let mut conds = vec!["metric_name = ?".to_string()];
                    if !q.entity_id.trim().is_empty() {
                        conds.push("entity_id = ?".to_string());
                    }
                    for k in q.tags.keys() {
                        let escaped = k.replace('\\', "\\\\").replace('"', "\\\"").replace('\'', "''");
                        conds.push(format!("JSON_UNQUOTE(JSON_EXTRACT(tags, '$.\"{escaped}\"')) = ?"));
                    }
                    let sql = format!("DELETE FROM {table} WHERE {}", conds.join(" AND "));
                    let mut query = sqlx::query(&sql).bind(&q.metric_name);
                    if !q.entity_id.trim().is_empty() {
                        query = query.bind(&q.entity_id);
                    }
                    for v in q.tags.values() {
                        query = query.bind(v);
                    }
                    let r = query.execute(&mut *tx).await.map_err(|e| e.to_string())?;
                    total += r.rows_affected();
                }
                if metric_wide {
                    sqlx::query(&format!(
                        "DELETE FROM {} WHERE metric_name = ?",
                        t.watermarks
                    ))
                    .bind(&q.metric_name)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| e.to_string())?;
                }
                tx.commit().await.map_err(|e| e.to_string())?;
            }
            Self::Postgres(p) => {
                let mut tx = p.begin().await.map_err(|e| e.to_string())?;
                for table in [&t.points, &t.rollups] {
                    let mut idx = 1usize;
                    let mut conds = vec![format!("metric_name = ${idx}")];
                    idx += 1;
                    if !q.entity_id.trim().is_empty() {
                        conds.push(format!("entity_id = ${idx}"));
                        idx += 1;
                    }
                    for k in q.tags.keys() {
                        let escaped = k.replace('\'', "''");
                        conds.push(format!("tags->>'{escaped}' = ${idx}"));
                        idx += 1;
                    }
                    let sql = format!("DELETE FROM {table} WHERE {}", conds.join(" AND "));
                    let mut query = sqlx::query(&sql).bind(&q.metric_name);
                    if !q.entity_id.trim().is_empty() {
                        query = query.bind(&q.entity_id);
                    }
                    for v in q.tags.values() {
                        query = query.bind(v);
                    }
                    let r = query.execute(&mut *tx).await.map_err(|e| e.to_string())?;
                    total += r.rows_affected();
                }
                if metric_wide {
                    sqlx::query(&format!(
                        "DELETE FROM {} WHERE metric_name = $1",
                        t.watermarks
                    ))
                    .bind(&q.metric_name)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| e.to_string())?;
                }
                tx.commit().await.map_err(|e| e.to_string())?;
            }
        }
        Ok(total)
    }

    pub async fn entity_ids(&self, t: &TableNames, q: &Query) -> Result<Vec<String>, String> {
        let lower_nano = dt_to_nano(q.start);
        let upper_nano = dt_to_nano(q.end);
        let mut seen = HashSet::new();
        for (table, ts_col) in [(&t.points, "ts_nano"), (&t.rollups, "bucket_nano")] {
            match self {
                Self::MySql(p) => {
                    let mut conds = vec!["metric_name = ?".to_string()];
                    if !q.entity_id.trim().is_empty() {
                        conds.push("entity_id = ?".to_string());
                    }
                    if lower_nano > 0 {
                        conds.push(format!("{ts_col} >= ?"));
                    }
                    if upper_nano > 0 {
                        conds.push(format!("{ts_col} <= ?"));
                    }
                    for k in q.tags.keys() {
                        let escaped = k.replace('\\', "\\\\").replace('"', "\\\"").replace('\'', "''");
                        conds.push(format!("JSON_UNQUOTE(JSON_EXTRACT(tags, '$.\"{escaped}\"')) = ?"));
                    }
                    let sql = format!("SELECT DISTINCT entity_id FROM {table} WHERE {}", conds.join(" AND "));
                    let mut query = sqlx::query(&sql).bind(&q.metric_name);
                    if !q.entity_id.trim().is_empty() {
                        query = query.bind(&q.entity_id);
                    }
                    if lower_nano > 0 {
                        query = query.bind(lower_nano);
                    }
                    if upper_nano > 0 {
                        query = query.bind(upper_nano);
                    }
                    for v in q.tags.values() {
                        query = query.bind(v);
                    }
                    let rows = query.fetch_all(p).await.map_err(|e| e.to_string())?;
                    for r in rows {
                        if let Ok(eid) = r.try_get::<String, _>(0) {
                            seen.insert(eid);
                        }
                    }
                }
                Self::Postgres(p) => {
                    let mut idx = 1usize;
                    let mut conds = vec![format!("metric_name = ${idx}")];
                    idx += 1;
                    if !q.entity_id.trim().is_empty() {
                        conds.push(format!("entity_id = ${idx}"));
                        idx += 1;
                    }
                    if lower_nano > 0 {
                        conds.push(format!("{ts_col} >= ${idx}"));
                        idx += 1;
                    }
                    if upper_nano > 0 {
                        conds.push(format!("{ts_col} <= ${idx}"));
                        idx += 1;
                    }
                    for k in q.tags.keys() {
                        let escaped = k.replace('\'', "''");
                        conds.push(format!("tags->>'{escaped}' = ${idx}"));
                        idx += 1;
                    }
                    let sql = format!("SELECT DISTINCT entity_id FROM {table} WHERE {}", conds.join(" AND "));
                    let mut query = sqlx::query(&sql).bind(&q.metric_name);
                    if !q.entity_id.trim().is_empty() {
                        query = query.bind(&q.entity_id);
                    }
                    if lower_nano > 0 {
                        query = query.bind(lower_nano);
                    }
                    if upper_nano > 0 {
                        query = query.bind(upper_nano);
                    }
                    for v in q.tags.values() {
                        query = query.bind(v);
                    }
                    let rows = query.fetch_all(p).await.map_err(|e| e.to_string())?;
                    for r in rows {
                        if let Ok(eid) = r.try_get::<String, _>(0) {
                            seen.insert(eid);
                        }
                    }
                }
            }
        }
        let mut out: Vec<String> = seen.into_iter().collect();
        out.sort();
        Ok(out)
    }

    pub async fn all_entity_ids(&self, t: &TableNames) -> Result<Vec<String>, String> {
        let sql = format!(
            "SELECT DISTINCT entity_id FROM {} UNION SELECT DISTINCT entity_id FROM {}",
            t.points, t.rollups
        );
        match self {
            Self::MySql(p) => {
                let rows = sqlx::query(&sql)
                    .fetch_all(p)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(rows
                    .into_iter()
                    .filter_map(|r| r.try_get::<String, _>(0).ok())
                    .collect())
            }
            Self::Postgres(p) => {
                let rows = sqlx::query(&sql)
                    .fetch_all(p)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(rows
                    .into_iter()
                    .filter_map(|r| r.try_get::<String, _>(0).ok())
                    .collect())
            }
        }
    }

    pub async fn metric_entity_tag_values(
        &self,
        t: &TableNames,
        metric_name: &str,
        tag_key: &str,
    ) -> Result<Vec<EntityTagValue>, String> {
        let mut out = std::collections::HashSet::new();
        match self {
            Self::MySql(p) => {
                let escaped = tag_key.replace('\\', "\\\\").replace('"', "\\\"").replace('\'', "''");
                for table in [&t.points, &t.rollups] {
                    let sql = format!(
                        "SELECT DISTINCT entity_id, JSON_UNQUOTE(JSON_EXTRACT(tags, '$.\"{escaped}\"')) AS tv
                         FROM {table} WHERE metric_name = ?"
                    );
                    let rows = sqlx::query(&sql)
                        .bind(metric_name)
                        .fetch_all(p)
                        .await
                        .map_err(|e| e.to_string())?;
                    for r in rows {
                        let eid: String = r.try_get(0).unwrap_or_default();
                        let tv: Option<String> = r.try_get(1).unwrap_or(None);
                        if let Some(v) = tv.filter(|s| !s.is_empty()) {
                            out.insert(EntityTagValue {
                                entity_id: eid,
                                tag_value: v,
                            });
                        }
                    }
                }
            }
            Self::Postgres(p) => {
                let escaped = tag_key.replace('\'', "''");
                for table in [&t.points, &t.rollups] {
                    let sql = format!(
                        "SELECT DISTINCT entity_id, tags->>'{escaped}' AS tv FROM {table} WHERE metric_name = $1"
                    );
                    let rows = sqlx::query(&sql)
                        .bind(metric_name)
                        .fetch_all(p)
                        .await
                        .map_err(|e| e.to_string())?;
                    for r in rows {
                        let eid: String = r.try_get(0).unwrap_or_default();
                        let tv: Option<String> = r.try_get(1).unwrap_or(None);
                        if let Some(v) = tv.filter(|s| !s.is_empty()) {
                            out.insert(EntityTagValue {
                                entity_id: eid,
                                tag_value: v,
                            });
                        }
                    }
                }
            }
        }
        Ok(out.into_iter().collect())
    }

    pub async fn storage_size(&self, t: &TableNames) -> Result<i64, String> {
        match self {
            Self::MySql(p) => {
                let row = sqlx::query(
                    "SELECT CAST(COALESCE(SUM(DATA_LENGTH + INDEX_LENGTH), 0) AS SIGNED)
                     FROM information_schema.TABLES
                     WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN (?, ?, ?, ?)",
                )
                .bind(&t.definitions)
                .bind(&t.points)
                .bind(&t.rollups)
                .bind(&t.watermarks)
                .fetch_one(p)
                .await
                .map_err(|e| format!("metric: query mysql storage size: {e}"))?;
                Ok(row.try_get::<i64, _>(0).unwrap_or(0))
            }
            Self::Postgres(p) => {
                let row = sqlx::query(
                    "SELECT COALESCE(SUM(pg_total_relation_size(c.oid)), 0)::BIGINT
                     FROM pg_catalog.pg_class AS c
                     JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                     WHERE n.nspname = current_schema() AND c.relname IN ($1, $2, $3, $4)",
                )
                .bind(t.definitions.to_ascii_lowercase())
                .bind(t.points.to_ascii_lowercase())
                .bind(t.rollups.to_ascii_lowercase())
                .bind(t.watermarks.to_ascii_lowercase())
                .fetch_one(p)
                .await
                .map_err(|e| format!("metric: query postgresql storage size: {e}"))?;
                Ok(row.try_get::<i64, _>(0).unwrap_or(0))
            }
        }
    }

    pub async fn reclaim_space(&self, t: &TableNames) -> Result<(), String> {
        match self {
            Self::MySql(p) => {
                let sql = format!(
                    "OPTIMIZE TABLE `{}`, `{}`, `{}`, `{}`",
                    t.definitions, t.points, t.rollups, t.watermarks
                );
                sqlx::query(&sql)
                    .fetch_all(p)
                    .await
                    .map_err(|e| format!("metric: optimize MySQL metric tables: {e}"))?;
                Ok(())
            }
            Self::Postgres(p) => {
                let sql = format!(
                    "VACUUM (FULL, ANALYZE) \"{}\", \"{}\", \"{}\", \"{}\"",
                    t.definitions.to_ascii_lowercase(),
                    t.points.to_ascii_lowercase(),
                    t.rollups.to_ascii_lowercase(),
                    t.watermarks.to_ascii_lowercase()
                );
                sqlx::query(&sql)
                    .execute(p)
                    .await
                    .map_err(|e| format!("metric: vacuum PostgreSQL metric tables: {e}"))?;
                Ok(())
            }
        }
    }
}

fn is_serialization_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("40001")
        || lower.contains("40p01")
        || lower.contains("1213")
        || lower.contains("deadlock")
        || lower.contains("could not serialize")
        || lower.contains("serialization failure")
}

/// External (MySQL/PostgreSQL) rollup tables have no `loss_count` column because packet loss is
/// stored in the separate physical `ping.loss` metric. Store only valid latency sample counts so
/// packet losses do not dilute latency averages, and skip all-loss buckets instead of writing 0ms.
pub(crate) fn normalize_external_ping_buckets(
    metric_name: &str,
    buckets: &mut BTreeMap<(String, String, i64), RollupBucket>,
) {
    if metric_name != SQLITE_MERGED_PING_LATENCY_METRIC {
        return;
    }
    buckets.retain(|_, b| {
        let valid_count = b.count.saturating_sub(b.loss_count);
        if valid_count <= 0 {
            return false;
        }
        b.count = valid_count;
        b.loss_count = 0;
        true
    });
}

fn build_ping_hour_buckets(
    metric_name: &str,
    finest_nano: i64,
    comp: f64,
    buckets: &BTreeMap<(String, String, i64), RollupBucket>,
) -> Option<BTreeMap<(String, String, i64), RollupBucket>> {
    if metric_name != SQLITE_MERGED_PING_LATENCY_METRIC
        || finest_nano <= 0
        || finest_nano >= HOUR_NANO
        || HOUR_NANO % finest_nano != 0
        || buckets.is_empty()
    {
        return None;
    }
    let mut hmap: BTreeMap<(String, String, i64), RollupBucket> = BTreeMap::new();
    for ((eid, th, bkt), b) in buckets {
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
}

fn fold_rollups_to_coarse(
    fine_rows: Vec<StoredRollupRow>,
    coarse_nano: i64,
    comp: f64,
) -> BTreeMap<(String, String, i64), RollupBucket> {
    let mut cmap: BTreeMap<(String, String, i64), RollupBucket> = BTreeMap::new();
    for r in fine_rows {
        let cbkt = floor_div_nano(r.bucket_nano, coarse_nano);
        let mut src = RollupBucket::from_stored_row(&r);
        let entry = cmap
            .entry((r.entity_id, r.tags_hash.clone(), cbkt))
            .or_insert_with(|| {
                let mut b = RollupBucket::new(comp, false);
                b.tags_hash = r.tags_hash;
                b.tags_json = r.tags_json;
                b
            });
        entry.merge_stored(&mut src);
    }
    cmap
}

async fn mysql_set_watermark_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::MySql>,
    t: &TableNames,
    metric_name: &str,
    wm: i64,
    now_nano: i64,
) -> Result<(), String> {
    sqlx::query(&format!(
        "INSERT INTO {} (metric_name, watermark_nano, updated_at) VALUES (?, ?, ?)
         ON DUPLICATE KEY UPDATE watermark_nano = VALUES(watermark_nano), updated_at = VALUES(updated_at)",
        t.watermarks
    ))
    .bind(metric_name)
    .bind(wm)
    .bind(now_nano)
    .execute(&mut **tx)
    .await
    .map_err(|e| e.to_string())?;
    Ok(())
}

async fn pg_set_watermark_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    t: &TableNames,
    metric_name: &str,
    wm: i64,
    now_nano: i64,
) -> Result<(), String> {
    sqlx::query(&format!(
        "INSERT INTO {} (metric_name, watermark_nano, updated_at) VALUES ($1, $2, $3)
         ON CONFLICT(metric_name) DO UPDATE SET watermark_nano = EXCLUDED.watermark_nano, updated_at = EXCLUDED.updated_at",
        t.watermarks
    ))
    .bind(metric_name)
    .bind(wm)
    .bind(now_nano)
    .execute(&mut **tx)
    .await
    .map_err(|e| e.to_string())?;
    Ok(())
}

async fn mysql_scan_rollups_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::MySql>,
    t: &TableNames,
    metric_name: &str,
    res_nano: i64,
    upper_exclusive: i64,
    need_digest: bool,
) -> Result<Vec<StoredRollupRow>, String> {
    let cols = if need_digest {
        "entity_id, tags_hash, tags, bucket_nano, count, sum, sum_sq, min_val, max_val, first_val, first_ts, last_val, last_ts, digest"
    } else {
        "entity_id, tags_hash, tags, bucket_nano, count, sum, sum_sq, min_val, max_val, first_val, first_ts, last_val, last_ts"
    };
    let rows = sqlx::query(&format!(
        "SELECT {cols} FROM {} WHERE metric_name = ? AND resolution_nano = ? AND bucket_nano < ? ORDER BY bucket_nano ASC",
        t.rollups
    ))
    .bind(metric_name)
    .bind(res_nano)
    .bind(upper_exclusive)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let tags_v: serde_json::Value = r.try_get("tags").unwrap_or_default();
        let digest = if need_digest {
            let blob: Option<Vec<u8>> = r.try_get("digest").unwrap_or(None);
            match blob {
                Some(b) if !b.is_empty() => Some(TDigest::decode(&b)?),
                _ => None,
            }
        } else {
            None
        };
        out.push(StoredRollupRow {
            entity_id: r.try_get("entity_id").unwrap_or_default(),
            tags_hash: r.try_get("tags_hash").unwrap_or_default(),
            tags_json: tags_v.to_string(),
            bucket_nano: r.try_get("bucket_nano").unwrap_or(0),
            count: r.try_get("count").unwrap_or(0),
            loss_count: 0,
            sum: r.try_get("sum").unwrap_or(0.0),
            sum_sq: r.try_get("sum_sq").unwrap_or(0.0),
            min: r.try_get("min_val").unwrap_or(0.0),
            max: r.try_get("max_val").unwrap_or(0.0),
            first_val: r.try_get("first_val").unwrap_or(0.0),
            first_ts: r.try_get("first_ts").unwrap_or(0),
            last_val: r.try_get("last_val").unwrap_or(0.0),
            last_ts: r.try_get("last_ts").unwrap_or(0),
            digest,
        });
    }
    Ok(out)
}

async fn pg_scan_rollups_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    t: &TableNames,
    metric_name: &str,
    res_nano: i64,
    upper_exclusive: i64,
    need_digest: bool,
) -> Result<Vec<StoredRollupRow>, String> {
    let cols = if need_digest {
        "entity_id, tags_hash, tags, bucket_nano, count, sum, sum_sq, min_val, max_val, first_val, first_ts, last_val, last_ts, digest"
    } else {
        "entity_id, tags_hash, tags, bucket_nano, count, sum, sum_sq, min_val, max_val, first_val, first_ts, last_val, last_ts"
    };
    let rows = sqlx::query(&format!(
        "SELECT {cols} FROM {} WHERE metric_name = $1 AND resolution_nano = $2 AND bucket_nano < $3 ORDER BY bucket_nano ASC",
        t.rollups
    ))
    .bind(metric_name)
    .bind(res_nano)
    .bind(upper_exclusive)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let tags_v: serde_json::Value = r.try_get("tags").unwrap_or_default();
        let digest = if need_digest {
            let blob: Option<Vec<u8>> = r.try_get("digest").unwrap_or(None);
            match blob {
                Some(b) if !b.is_empty() => Some(TDigest::decode(&b)?),
                _ => None,
            }
        } else {
            None
        };
        out.push(StoredRollupRow {
            entity_id: r.try_get("entity_id").unwrap_or_default(),
            tags_hash: r.try_get("tags_hash").unwrap_or_default(),
            tags_json: tags_v.to_string(),
            bucket_nano: r.try_get("bucket_nano").unwrap_or(0),
            count: r.try_get("count").unwrap_or(0),
            loss_count: 0,
            sum: r.try_get("sum").unwrap_or(0.0),
            sum_sq: r.try_get("sum_sq").unwrap_or(0.0),
            min: r.try_get("min_val").unwrap_or(0.0),
            max: r.try_get("max_val").unwrap_or(0.0),
            first_val: r.try_get("first_val").unwrap_or(0.0),
            first_ts: r.try_get("first_ts").unwrap_or(0),
            last_val: r.try_get("last_val").unwrap_or(0.0),
            last_ts: r.try_get("last_ts").unwrap_or(0),
            digest,
        });
    }
    Ok(out)
}

async fn mysql_merge_rollups_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::MySql>,
    t: &TableNames,
    metric_name: &str,
    res_nano: i64,
    buckets: BTreeMap<(String, String, i64), RollupBucket>,
    now_nano: i64,
    need_digest: bool,
    replace_existing: bool,
) -> Result<usize, String> {
    if buckets.is_empty() {
        return Ok(0);
    }
    let select_sql = format!(
        "SELECT tags, count, sum, sum_sq, min_val, max_val, first_val, first_ts, last_val, last_ts, digest
         FROM {} WHERE metric_name = ? AND entity_id = ? AND tags_hash = ? AND resolution_nano = ? AND bucket_nano = ?",
        t.rollups
    );
    let upsert_sql = format!(
        "INSERT INTO {} (metric_name, entity_id, tags_hash, tags, resolution_nano, bucket_nano,
            count, sum, sum_sq, min_val, max_val, first_val, first_ts, last_val, last_ts, digest, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE
            tags = VALUES(tags), count = VALUES(count), sum = VALUES(sum), sum_sq = VALUES(sum_sq),
            min_val = VALUES(min_val), max_val = VALUES(max_val), first_val = VALUES(first_val),
            first_ts = VALUES(first_ts), last_val = VALUES(last_val), last_ts = VALUES(last_ts),
            digest = VALUES(digest), created_at = VALUES(created_at)",
        t.rollups
    );
    let mut written = 0usize;
    for ((eid, th, bkt), mut bucket) in buckets {
        if !replace_existing {
            if let Some(ex) = sqlx::query(&select_sql)
                .bind(metric_name)
                .bind(&eid)
                .bind(&th)
                .bind(res_nano)
                .bind(bkt)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|e| e.to_string())?
            {
                let tags_v: serde_json::Value = ex.try_get("tags").unwrap_or_default();
                let digest = if need_digest {
                    let blob: Option<Vec<u8>> = ex.try_get("digest").unwrap_or(None);
                    match blob {
                        Some(b) if !b.is_empty() => Some(TDigest::decode(&b)?),
                        _ => None,
                    }
                } else {
                    None
                };
                let mut ex_b = RollupBucket {
                    count: ex.try_get("count").unwrap_or(0),
                    loss_count: 0,
                    sum: ex.try_get("sum").unwrap_or(0.0),
                    sum_sq: ex.try_get("sum_sq").unwrap_or(0.0),
                    min: ex.try_get("min_val").unwrap_or(0.0),
                    max: ex.try_get("max_val").unwrap_or(0.0),
                    first_val: ex.try_get("first_val").unwrap_or(0.0),
                    first_ts: ex.try_get("first_ts").unwrap_or(0),
                    last_val: ex.try_get("last_val").unwrap_or(0.0),
                    last_ts: ex.try_get("last_ts").unwrap_or(0),
                    digest,
                    tags_hash: th.clone(),
                    tags_json: tags_v.to_string(),
                };
                ex_b.merge_stored(&mut bucket);
                bucket = ex_b;
            }
        }
        let row = bucket.into_stored_row(eid, bkt);
        let digest_bytes = row.digest.clone().map(|mut d| d.encode());
        sqlx::query(&upsert_sql)
            .bind(metric_name)
            .bind(&row.entity_id)
            .bind(&row.tags_hash)
            .bind(&row.tags_json)
            .bind(res_nano)
            .bind(row.bucket_nano)
            .bind(row.count)
            .bind(row.sum)
            .bind(row.sum_sq)
            .bind(row.min)
            .bind(row.max)
            .bind(row.first_val)
            .bind(row.first_ts)
            .bind(row.last_val)
            .bind(row.last_ts)
            .bind(digest_bytes)
            .bind(now_nano)
            .execute(&mut **tx)
            .await
            .map_err(|e| e.to_string())?;
        written += 1;
    }
    Ok(written)
}

async fn pg_merge_rollups_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    t: &TableNames,
    metric_name: &str,
    res_nano: i64,
    buckets: BTreeMap<(String, String, i64), RollupBucket>,
    now_nano: i64,
    need_digest: bool,
    replace_existing: bool,
) -> Result<usize, String> {
    if buckets.is_empty() {
        return Ok(0);
    }
    let select_sql = format!(
        "SELECT tags, count, sum, sum_sq, min_val, max_val, first_val, first_ts, last_val, last_ts, digest
         FROM {} WHERE metric_name = $1 AND entity_id = $2 AND tags_hash = $3 AND resolution_nano = $4 AND bucket_nano = $5",
        t.rollups
    );
    let upsert_sql = format!(
        "INSERT INTO {} (metric_name, entity_id, tags_hash, tags, resolution_nano, bucket_nano,
            count, sum, sum_sq, min_val, max_val, first_val, first_ts, last_val, last_ts, digest, created_at)
         VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
         ON CONFLICT(metric_name, entity_id, tags_hash, resolution_nano, bucket_nano) DO UPDATE SET
            tags = EXCLUDED.tags, count = EXCLUDED.count, sum = EXCLUDED.sum, sum_sq = EXCLUDED.sum_sq,
            min_val = EXCLUDED.min_val, max_val = EXCLUDED.max_val, first_val = EXCLUDED.first_val,
            first_ts = EXCLUDED.first_ts, last_val = EXCLUDED.last_val, last_ts = EXCLUDED.last_ts,
            digest = EXCLUDED.digest, created_at = EXCLUDED.created_at",
        t.rollups
    );
    let mut written = 0usize;
    for ((eid, th, bkt), mut bucket) in buckets {
        if !replace_existing {
            if let Some(ex) = sqlx::query(&select_sql)
                .bind(metric_name)
                .bind(&eid)
                .bind(&th)
                .bind(res_nano)
                .bind(bkt)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|e| e.to_string())?
            {
                let tags_v: serde_json::Value = ex.try_get("tags").unwrap_or_default();
                let digest = if need_digest {
                    let blob: Option<Vec<u8>> = ex.try_get("digest").unwrap_or(None);
                    match blob {
                        Some(b) if !b.is_empty() => Some(TDigest::decode(&b)?),
                        _ => None,
                    }
                } else {
                    None
                };
                let mut ex_b = RollupBucket {
                    count: ex.try_get("count").unwrap_or(0),
                    loss_count: 0,
                    sum: ex.try_get("sum").unwrap_or(0.0),
                    sum_sq: ex.try_get("sum_sq").unwrap_or(0.0),
                    min: ex.try_get("min_val").unwrap_or(0.0),
                    max: ex.try_get("max_val").unwrap_or(0.0),
                    first_val: ex.try_get("first_val").unwrap_or(0.0),
                    first_ts: ex.try_get("first_ts").unwrap_or(0),
                    last_val: ex.try_get("last_val").unwrap_or(0.0),
                    last_ts: ex.try_get("last_ts").unwrap_or(0),
                    digest,
                    tags_hash: th.clone(),
                    tags_json: tags_v.to_string(),
                };
                ex_b.merge_stored(&mut bucket);
                bucket = ex_b;
            }
        }
        let row = bucket.into_stored_row(eid, bkt);
        let digest_bytes = row.digest.clone().map(|mut d| d.encode());
        sqlx::query(&upsert_sql)
            .bind(metric_name)
            .bind(&row.entity_id)
            .bind(&row.tags_hash)
            .bind(&row.tags_json)
            .bind(res_nano)
            .bind(row.bucket_nano)
            .bind(row.count)
            .bind(row.sum)
            .bind(row.sum_sq)
            .bind(row.min)
            .bind(row.max)
            .bind(row.first_val)
            .bind(row.first_ts)
            .bind(row.last_val)
            .bind(row.last_ts)
            .bind(digest_bytes)
            .bind(now_nano)
            .execute(&mut **tx)
            .await
            .map_err(|e| e.to_string())?;
        written += 1;
    }
    Ok(written)
}

pub fn normalize_mysql_url(dsn: &str) -> Result<String, String> {
    let trimmed = dsn.trim();
    if trimmed.to_ascii_lowercase().starts_with("mysql://") {
        return Ok(trimmed.to_string());
    }
    // Convert go-sql-driver/mysql DSN: [user[:pass]@][net[(addr)]]/dbname[?params]
    // Find the dbname separator '/' from the right so passwords containing '@', ':', '/', '?', '#'
    // and unix(/path/to/sock) paths are handled without mis-splitting.
    let slash_pos = trimmed
        .rfind(")/")
        .map(|p| p + 1)
        .or_else(|| trimmed.rfind("@/").map(|p| p + 1))
        .or_else(|| trimmed.rfind('/'))
        .ok_or_else(|| "invalid mysql dsn: missing /dbname".to_string())?;

    let before_slash = &trimmed[..slash_pos];
    let db_and_query = &trimmed[slash_pos + 1..];
    let (auth_part, addr_part) = match before_slash.rsplit_once('@') {
        Some((a, r)) => (Some(a), r),
        None => (None, before_slash),
    };

    let (dbname, raw_query) = match db_and_query.split_once('?') {
        Some((d, q)) => (d, Some(q)),
        None => (db_and_query, None),
    };

    let mut socket_path: Option<String> = None;
    let host_port = if let Some(inner) = addr_part
        .strip_prefix("tcp(")
        .and_then(|s| s.strip_suffix(')'))
    {
        inner.to_string()
    } else if let Some(inner) = addr_part
        .strip_prefix("unix(")
        .and_then(|s| s.strip_suffix(')'))
    {
        socket_path = Some(inner.to_string());
        "localhost".to_string()
    } else if addr_part.is_empty() {
        "127.0.0.1:3306".to_string()
    } else {
        addr_part.to_string()
    };

    let base = format!("mysql://{host_port}/{dbname}");
    let mut parsed =
        url::Url::parse(&base).map_err(|e| format!("invalid mysql dsn host/db: {e}"))?;
    if let Some(auth) = auth_part {
        let (user, pass) = match auth.split_once(':') {
            Some((u, p)) => (u, Some(p)),
            None => (auth, None),
        };
        parsed
            .set_username(user)
            .map_err(|_| "invalid mysql dsn username".to_string())?;
        if let Some(p) = pass {
            parsed
                .set_password(Some(p))
                .map_err(|_| "invalid mysql dsn password".to_string())?;
        }
    }
    if let Some(q) = raw_query {
        if !q.is_empty() {
            parsed.set_query(Some(q));
        }
    }
    if let Some(sock) = socket_path {
        parsed.query_pairs_mut().append_pair("socket", &sock);
    }
    Ok(parsed.to_string())
}

fn parse_libpq_kv_pairs(input: &str) -> Result<Vec<(String, String)>, String> {
    let mut pairs = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;
    let n = chars.len();
    while i < n {
        while i < n && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= n {
            break;
        }
        let key_start = i;
        while i < n && chars[i] != '=' && !chars[i].is_whitespace() {
            i += 1;
        }
        let key: String = chars[key_start..i].iter().collect();
        while i < n && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= n || chars[i] != '=' {
            return Err(format!("invalid postgresql dsn near {key:?}"));
        }
        i += 1; // skip '='
        while i < n && chars[i].is_whitespace() {
            i += 1;
        }
        let mut val = String::new();
        if i < n && (chars[i] == '\'' || chars[i] == '"') {
            let quote = chars[i];
            i += 1;
            let mut closed = false;
            while i < n {
                if chars[i] == '\\' && i + 1 < n {
                    i += 1;
                    val.push(chars[i]);
                    i += 1;
                } else if chars[i] == quote {
                    if i + 1 < n && chars[i + 1] == quote {
                        val.push(quote);
                        i += 2;
                    } else {
                        i += 1;
                        closed = true;
                        break;
                    }
                } else {
                    val.push(chars[i]);
                    i += 1;
                }
            }
            if !closed {
                return Err(format!("unterminated quoted value for key {key:?}"));
            }
        } else {
            while i < n && !chars[i].is_whitespace() {
                if chars[i] == '\\' && i + 1 < n {
                    i += 1;
                }
                val.push(chars[i]);
                i += 1;
            }
        }
        pairs.push((key, val));
    }
    Ok(pairs)
}

pub fn normalize_postgres_url(dsn: &str) -> Result<String, String> {
    let trimmed = dsn.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("postgres://") || lower.starts_with("postgresql://") {
        return Ok(trimmed.to_string());
    }
    let mut host = "127.0.0.1".to_string();
    let mut port = "5432".to_string();
    let mut user = String::new();
    let mut password: Option<String> = None;
    let mut dbname = String::new();
    let mut extra: Vec<(String, String)> = Vec::new();
    for (k, val) in parse_libpq_kv_pairs(trimmed)? {
        match k.to_ascii_lowercase().as_str() {
            "host" => host = val,
            "port" => port = val,
            "user" => user = val,
            "password" => password = Some(val),
            "dbname" => dbname = val,
            other => extra.push((other.to_string(), val)),
        }
    }
    let host_fmt = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host
    };
    let mut parsed = url::Url::parse(&format!("postgresql://{host_fmt}:{port}/"))
        .map_err(|e| format!("invalid postgresql dsn host/port: {e}"))?;
    if !dbname.is_empty() {
        let encoded_db = percent_encoding::utf8_percent_encode(
            &dbname,
            percent_encoding::NON_ALPHANUMERIC,
        )
        .to_string();
        parsed.set_path(&format!("/{encoded_db}"));
    }
    if !user.is_empty() {
        parsed
            .set_username(&user)
            .map_err(|_| "invalid postgresql dsn username".to_string())?;
    }
    if let Some(ref p) = password {
        parsed
            .set_password(Some(p))
            .map_err(|_| "invalid postgresql dsn password".to_string())?;
    }
    if !extra.is_empty() {
        let mut qp = parsed.query_pairs_mut();
        for (k, v) in extra {
            qp.append_pair(&k, &v);
        }
    }
    Ok(parsed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_external_ping_buckets_filters_losses_and_empty_buckets() {
        let mut buckets: BTreeMap<(String, String, i64), RollupBucket> = BTreeMap::new();

        // Mixed bucket: 3 valid (20ms) + 2 lost (-1ms) -> valid_count = 3, sum = 60, avg = 20ms.
        let mut mixed = RollupBucket::new(100.0, true);
        for i in 0..3 {
            mixed.add_metric_point(SQLITE_MERGED_PING_LATENCY_METRIC, 20.0, 1_000 + i);
        }
        for i in 0..2 {
            mixed.add_metric_point(SQLITE_MERGED_PING_LATENCY_METRIC, -1.0, 2_000 + i);
        }
        buckets.insert(("node-a".into(), "t1".into(), 60_000_000_000), mixed);

        // All-loss bucket: 2 lost (-1ms) -> must be dropped so no fake 0ms/count=0 row is written.
        let mut all_loss = RollupBucket::new(100.0, true);
        all_loss.add_metric_point(SQLITE_MERGED_PING_LATENCY_METRIC, -1.0, 3_000);
        all_loss.add_metric_point(SQLITE_MERGED_PING_LATENCY_METRIC, -1.0, 4_000);
        buckets.insert(("node-a".into(), "t1".into(), 120_000_000_000), all_loss);

        normalize_external_ping_buckets(SQLITE_MERGED_PING_LATENCY_METRIC, &mut buckets);
        assert_eq!(buckets.len(), 1, "all-loss bucket must be skipped");
        let b = buckets.get(&("node-a".into(), "t1".into(), 60_000_000_000)).unwrap();
        assert_eq!(b.count, 3);
        assert_eq!(b.loss_count, 0);
        assert!((b.sum / (b.count as f64) - 20.0).abs() < 1e-9);

        // Direct 1h bucket built from normalized buckets preserves true valid count and avg.
        let hmap = build_ping_hour_buckets(
            SQLITE_MERGED_PING_LATENCY_METRIC,
            60_000_000_000,
            100.0,
            &buckets,
        )
        .expect("expected 1h bucket");
        let hb = hmap.get(&("node-a".into(), "t1".into(), 0)).unwrap();
        assert_eq!(hb.count, 3);
        assert_eq!(hb.loss_count, 0);
        assert!((hb.sum / (hb.count as f64) - 20.0).abs() < 1e-9);

        // Non-ping metric with negative values must remain untouched.
        let mut other: BTreeMap<(String, String, i64), RollupBucket> = BTreeMap::new();
        let mut neg = RollupBucket::new(100.0, false);
        neg.add_metric_point("sensor.temp", -5.0, 1_000);
        other.insert(("node-a".into(), "t0".into(), 60_000_000_000), neg);
        normalize_external_ping_buckets("sensor.temp", &mut other);
        let ob = other.get(&("node-a".into(), "t0".into(), 60_000_000_000)).unwrap();
        assert_eq!(ob.count, 1);
        assert!((ob.sum + 5.0).abs() < 1e-9);
    }
}
