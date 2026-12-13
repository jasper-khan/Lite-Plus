use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot, watch, Mutex as AsyncMutex, Notify, RwLock as AsyncRwLock};

use crate::database::config::{
    ConfigStore, METRIC_DB_DRIVER_KEY, METRIC_DB_DSN_KEY, METRIC_MAX_IDLE_CONNS_KEY,
    METRIC_MAX_OPEN_CONNS_KEY, METRIC_TABLE_PREFIX_KEY,
};
use crate::database::dbcore::DbCore;
use crate::database::models::{GpuRecord, MetricCleanupJob, PingRecord, Record};
use crate::metric::{
    floor_standard_interval, AggregatePoint, AggregateQuery, Aggregation, Config as MetricConfig,
    Definition, Driver, EntityTagValue, MaintenanceAction, MetricStore, MetricType, Order, Point,
    Query, RollupPolicy, RollupTier, SqliteFileSizes,
};
use crate::protocol::v2;
use crate::utils::log;

pub const METRIC_CPU: &str = "cpu.usage";
pub const METRIC_GPU: &str = "gpu.usage";
pub const METRIC_GPU_DEVICE_USAGE: &str = "gpu.device.usage";
pub const METRIC_GPU_MEM: &str = "gpu.memory.used";
pub const METRIC_GPU_MEM_TOTAL: &str = "gpu.memory.total";
pub const METRIC_GPU_TEMP: &str = "gpu.temperature";
pub const METRIC_RAM: &str = "memory.used";
pub const METRIC_SWAP: &str = "swap.used";
pub const METRIC_LOAD: &str = "load.average";
pub const METRIC_DISK: &str = "disk.used";
pub const METRIC_NET_IN: &str = "net.in.rate";
pub const METRIC_NET_OUT: &str = "net.out.rate";
pub const METRIC_NET_TOTAL_UP: &str = "net.total.up";
pub const METRIC_NET_TOTAL_DOWN: &str = "net.total.down";
pub const METRIC_TRAFFIC_UP: &str = "traffic.up";
pub const METRIC_TRAFFIC_DOWN: &str = "traffic.down";
pub const METRIC_PROCESS: &str = "process.count";
pub const METRIC_CONNECTIONS: &str = "connections.tcp";
pub const METRIC_CONNECTIONS_UDP: &str = "connections.udp";
pub const METRIC_PING_LATENCY: &str = "ping.latency_ms";
pub const METRIC_PING_LOSS: &str = "ping.loss";

pub const MIGRATION_TARGET_KEY: &str = "metric_migration_target";
pub const COMPACT_STEP_INTERVAL: Duration = Duration::from_secs(10);
pub const DEFAULT_ROLLUP_RAW_RETENTION: Duration = Duration::from_secs(15 * 60);
pub const DEFAULT_ROLLUP_FINEST_TIER: Duration = Duration::from_secs(60);

const DEFAULT_BUILTIN_METRIC_RETENTION_DAYS: i32 = 1;
const METRIC_WAL_CHECKPOINT_LIMIT: i64 = 64 * 1024 * 1024;
const CHECKPOINT_QUICK_RETRY_SECS: i64 = 30;
const CHECKPOINT_FULL_RETRY_SECS: i64 = 5 * 60;
const REPORT_BATCH_INTERVAL: Duration = Duration::from_secs(3);
const REPORT_BATCH_QUEUE_SIZE: usize = 4096;
const PING_BATCH_QUEUE_SIZE: usize = 4096;
const REPORT_TRAFFIC_RATE_MULTIPLIER: i64 = 4;
const REPORT_TRAFFIC_RATE_ALLOWANCE: i64 = 64 * 1024 * 1024;
const STORE_MIGRATION_WINDOW_SECS: i64 = 6 * 3600;

pub const ERR_METRIC_WRITE_BLOCKED: &str = "metric writes are blocked for a deleted target";
pub const ERR_STORE_NOT_INITIALIZED: &str = "metric store not initialized";
pub const ERR_STORE_BUSY: &str = "metric store is busy";
pub const ERR_COMPACT_IN_PROGRESS: &str = "metric store compact already in progress";

pub const LOAD_RECORD_METRIC_NAMES: &[&str] = &[
    METRIC_CPU,
    METRIC_GPU,
    METRIC_RAM,
    METRIC_SWAP,
    METRIC_LOAD,
    METRIC_DISK,
    METRIC_NET_IN,
    METRIC_NET_OUT,
    METRIC_NET_TOTAL_UP,
    METRIC_NET_TOTAL_DOWN,
    METRIC_TRAFFIC_UP,
    METRIC_TRAFFIC_DOWN,
    METRIC_PROCESS,
    METRIC_CONNECTIONS,
    METRIC_CONNECTIONS_UDP,
];

pub const GPU_DEVICE_RECORD_METRIC_NAMES: &[&str] = &[
    METRIC_GPU_DEVICE_USAGE,
    METRIC_GPU_MEM,
    METRIC_GPU_MEM_TOTAL,
    METRIC_GPU_TEMP,
];

pub const PING_METRIC_NAMES: &[&str] = &[METRIC_PING_LATENCY, METRIC_PING_LOSS];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricStoreConfig {
    pub driver: String,
    pub dsn: String,
    pub table_prefix: String,
    pub max_open_conns: u32,
    pub max_idle_conns: u32,
}

impl Default for MetricStoreConfig {
    fn default() -> Self {
        Self {
            driver: "sqlite".to_string(),
            dsn: "./data/metrics.db".to_string(),
            table_prefix: "metric_".to_string(),
            max_open_conns: 25,
            max_idle_conns: 5,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct RetentionSummary {
    pub all_positive: bool,
    pub max_days: i32,
}

#[derive(Debug, Clone)]
pub struct StorageInfo {
    pub driver: Driver,
    pub action: MaintenanceAction,
    pub size: i64,
    pub files: Option<SqliteFileSizes>,
}

#[derive(Debug, Clone)]
pub struct MaintenanceResult {
    pub driver: Driver,
    pub action: MaintenanceAction,
    pub before: i64,
    pub after: i64,
    pub before_size_error: Option<String>,
    pub after_size_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PingAssignment {
    pub client: String,
    pub task_id: u64,
}

#[derive(Debug, Clone, Default)]
pub struct OrphanCleanupResult {
    pub entities: usize,
    pub ping_tasks: usize,
    pub ping_assignments: usize,
}

#[derive(Debug, Clone, Default)]
pub struct DashboardTrafficRecord {
    pub client: String,
    pub time: DateTime<Utc>,
    pub net_total_up: i64,
    pub net_total_down: i64,
    pub traffic_up: i64,
    pub traffic_down: i64,
    pub traffic_up_set: bool,
    pub traffic_down_set: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DigestHandoffStatus {
    pub metric: String,
    pub reason: String,
    pub at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuntimeStatus {
    pub driver: String,
    pub compacting: bool,
    pub current_metric: String,
    pub progress: usize,
    pub total: usize,
    pub cycle_started_at: Option<DateTime<Utc>>,
    pub last_step_at: Option<DateTime<Utc>>,
    pub last_cycle_completed_at: Option<DateTime<Utc>>,
    pub last_checkpoint_attempt_at: Option<DateTime<Utc>>,
    pub last_checkpoint_success_at: Option<DateTime<Utc>>,
    pub next_checkpoint_at: Option<DateTime<Utc>>,
    pub checkpoint_pending: bool,
    pub consecutive_checkpoint_failures: i64,
    pub consecutive_cycle_failures: i64,
    pub last_error: String,
    pub cycle_written: usize,
    pub digest_handoff_deferred: Vec<DigestHandoffStatus>,
    pub last_digest_handoff_deferred_at: Option<DateTime<Utc>>,
    #[serde(skip)]
    cycle_error: String,
    #[serde(skip)]
    checkpoint_quick_retry_at: Option<DateTime<Utc>>,
    #[serde(skip)]
    checkpoint_full_retry_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoreMigrationProgress {
    pub status: String,
    pub source_driver: String,
    pub source_dsn: String,
    pub target_driver: String,
    pub target_dsn: String,
    pub total_metrics: usize,
    pub current_metric: String,
    pub metrics_done: usize,
    pub migrated_points: i64,
    pub start_time: Option<DateTime<Utc>>,
    pub end_time: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Clone, Default)]
pub struct PingLossStats {
    pub total: i64,
    pub lost: i64,
}

impl PingLossStats {
    pub fn loss_rate(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            self.lost as f64 / self.total as f64 * 100.0
        }
    }

    pub fn loss_ratio(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            self.lost as f64 / self.total as f64
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct PingHealthStats {
    pub total: i64,
    pub lost: i64,
    pub successful: i64,
    pub average_latency_ms: f64,
    pub min_latency_ms: f64,
    pub max_latency_ms: f64,
    pub has_latency: bool,
    pub first_successful_at: Option<DateTime<Utc>>,
    pub last_successful_at: Option<DateTime<Utc>>,
}

impl PingHealthStats {
    pub fn loss_rate(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            self.lost as f64 / self.total as f64 * 100.0
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct PingBaselineCandidate {
    pub successful: i64,
    pub median_ms: f64,
}

pub fn adaptive_baseline_range(
    now: DateTime<Utc>,
    latency_window_seconds: i32,
    baseline_window_seconds: i32,
    started_at: Option<DateTime<Utc>>,
) -> (DateTime<Utc>, DateTime<Utc>) {
    let lw = latency_window_seconds.max(0) as i64;
    let bw = baseline_window_seconds.max(0) as i64;
    let mut end = now - ChronoDuration::seconds(lw);
    if lw > 0 {
        end -= ChronoDuration::nanoseconds(1);
    }
    let mut start = end - ChronoDuration::seconds(bw);
    if let Some(st) = started_at {
        let bound = st.with_timezone(&Utc);
        if bound > start {
            start = bound;
        }
    }
    (start, end)
}

pub fn latency_comparison_band(raw_low: f64, raw_high: f64, anchor: f64) -> (f64, f64, bool) {
    if !(raw_high > raw_low) || raw_low.is_nan() || raw_high.is_nan() || anchor.is_nan() {
        return (round_latency_ms(raw_low), round_latency_ms(raw_high), false);
    }
    let mut low = round_latency_ms(raw_low);
    let mut high = round_latency_ms(raw_high);
    if high > low {
        return (low, high, true);
    }
    let center = round_latency_ms(anchor);
    low = round_latency_ms(center - 0.01);
    high = round_latency_ms(center + 0.01);
    if high <= low {
        high = round_latency_ms(low + 0.01);
    }
    (low, high, high > low)
}

#[derive(Debug, Clone, Default)]
struct ReportTrafficValues {
    initialized: bool,
    timestamp: Option<DateTime<Utc>>,
    has_up: bool,
    total_up: i64,
    has_down: bool,
    total_down: i64,
    has_uptime: bool,
    uptime: i64,
}

#[derive(Default)]
struct DeletionGuards {
    entities: HashSet<String>,
    ping_tasks: HashSet<u64>,
    ping_assignments: HashSet<PingAssignment>,
}

enum BatchControl {
    Flush(oneshot::Sender<Result<(), String>>),
    Stop(oneshot::Sender<Result<(), String>>),
}

struct PingBatchItem {
    rec: PingRecord,
    done: oneshot::Sender<Result<(), String>>,
}

struct BatcherHandle {
    report_tx: mpsc::Sender<v2::Report>,
    ping_tx: mpsc::Sender<PingBatchItem>,
    control_tx: mpsc::Sender<BatchControl>,
    flush_nudge: Arc<Notify>,
    stopping: AtomicBool,
    queued_reports: AtomicI64,
    report_inflight: AtomicI64,
    ping_inflight: AtomicI64,
}

struct InflightGuard<'a>(&'a AtomicI64);
impl<'a> InflightGuard<'a> {
    fn enter(counter: &'a AtomicI64) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self(counter)
    }
}
impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

struct StoreMigrationState {
    progress: StoreMigrationProgress,
    cancel_tx: Option<watch::Sender<bool>>,
    done_rx: Option<watch::Receiver<bool>>,
    closing: bool,
}

impl Default for StoreMigrationState {
    fn default() -> Self {
        Self {
            progress: StoreMigrationProgress {
                status: "idle".to_string(),
                ..Default::default()
            },
            cancel_tx: None,
            done_rx: None,
            closing: false,
        }
    }
}

pub struct MetricStoreService {
    db: Arc<DbCore>,
    config: Arc<ConfigStore>,
    default_sqlite_path: PathBuf,
    store: RwLock<Option<Arc<MetricStore>>>,
    fingerprint: RwLock<String>,
    init_mu: AsyncMutex<()>,
    store_ops: Arc<AsyncRwLock<()>>,
    compact_ops: AsyncMutex<()>,
    compact_at: Mutex<usize>,
    cleanup_mu: AsyncMutex<()>,
    guards: RwLock<DeletionGuards>,
    traffic_states: Mutex<HashMap<String, ReportTrafficValues>>,
    runtime_status: RwLock<RuntimeStatus>,
    migration: Mutex<StoreMigrationState>,
    batcher: Mutex<Option<Arc<BatcherHandle>>>,
}

impl MetricStoreService {
    pub fn new(db: Arc<DbCore>, config: Arc<ConfigStore>, default_sqlite_path: PathBuf) -> Self {
        Self {
            db,
            config,
            default_sqlite_path,
            store: RwLock::new(None),
            fingerprint: RwLock::new(String::new()),
            init_mu: AsyncMutex::new(()),
            store_ops: Arc::new(AsyncRwLock::new(())),
            compact_ops: AsyncMutex::new(()),
            compact_at: Mutex::new(0),
            cleanup_mu: AsyncMutex::new(()),
            guards: RwLock::new(DeletionGuards::default()),
            traffic_states: Mutex::new(HashMap::new()),
            runtime_status: RwLock::new(RuntimeStatus::default()),
            migration: Mutex::new(StoreMigrationState::default()),
            batcher: Mutex::new(None),
        }
    }

    pub fn load_config(&self) -> MetricStoreConfig {
        let defaults = MetricStoreConfig::default();
        let driver = self
            .config
            .get_string_no_write(METRIC_DB_DRIVER_KEY, &defaults.driver);
        let dsn = self
            .config
            .get_string_no_write(METRIC_DB_DSN_KEY, &defaults.dsn);
        let table_prefix = self
            .config
            .get_string_no_write(METRIC_TABLE_PREFIX_KEY, &defaults.table_prefix);
        let max_open = self
            .config
            .get_i64_no_write(METRIC_MAX_OPEN_CONNS_KEY, defaults.max_open_conns as i64)
            .max(1) as u32;
        let max_idle = self
            .config
            .get_i64_no_write(METRIC_MAX_IDLE_CONNS_KEY, defaults.max_idle_conns as i64)
            .max(1) as u32;
        MetricStoreConfig {
            driver,
            dsn,
            table_prefix,
            max_open_conns: max_open,
            max_idle_conns: max_idle,
        }
    }

    pub fn build_metric_config(
        &self,
        cfg: &MetricStoreConfig,
        auto_migrate: bool,
    ) -> Result<MetricConfig, String> {
        let driver = resolve_driver_from_config(&cfg.driver, &cfg.dsn);
        let table_prefix = if cfg.table_prefix.trim().is_empty() {
            "metric_".to_string()
        } else {
            cfg.table_prefix.trim().to_string()
        };
        let rollup_policy = default_rollup_policy();
        let dsn = match driver {
            Driver::SQLite => {
                let raw = cfg.dsn.trim();
                if raw.is_empty() || raw == "./data/metrics.db" {
                    self.default_sqlite_path.to_string_lossy().to_string()
                } else {
                    strip_shared_cache(raw)
                }
            }
            Driver::MySQL | Driver::PostgreSQL => cfg.dsn.trim().to_string(),
        };
        let (max_open, max_idle) = match driver {
            Driver::SQLite => (1, 1),
            Driver::MySQL | Driver::PostgreSQL => {
                (cfg.max_open_conns.max(1), cfg.max_idle_conns.max(1))
            }
        };
        Ok(MetricConfig {
            driver,
            dsn,
            table_prefix,
            auto_migrate,
            max_open_conns: max_open,
            max_idle_conns: max_idle,
            connect_timeout: Duration::from_secs(30),
            sqlite_cache_size_kb: 4096,
            rollup_policy,
        })
    }

    async fn open_store_with_retention(
        &self,
        cfg: &MetricStoreConfig,
        default_retention_days: i32,
    ) -> Result<Arc<MetricStore>, String> {
        let metric_cfg = self.build_metric_config(cfg, true)?;
        let s = MetricStore::open(metric_cfg)
            .await
            .map_err(|e| format!("failed to open metric store: {e}"))?;
        if let Err(e) =
            ensure_builtin_metric_definitions(&s, default_retention_days).await
        {
            let _ = s.close().await;
            return Err(format!("failed to create metric definitions: {e}"));
        }
        Ok(s)
    }

    pub async fn initialize(&self) -> Result<(), String> {
        let _init_guard = self.init_mu.lock().await;
        if self.get_store().is_some() {
            return Ok(());
        }
        let cfg = self.load_config();
        let s = self
            .open_store_with_retention(&cfg, DEFAULT_BUILTIN_METRIC_RETENTION_DAYS)
            .await?;
        let driver = s.driver();
        {
            let mut g = self.store.write().unwrap();
            *g = Some(s);
        }
        {
            let mut fp = self.fingerprint.write().unwrap();
            *fp = target_fingerprint(&cfg);
        }
        self.reset_runtime_status(driver.as_str());
        {
            let mut m = self.migration.lock().unwrap();
            m.closing = false;
        }
        log::info(
            "metricstore",
            &format!("Metric store initialized successfully (driver={})", driver.as_str()),
        );
        Ok(())
    }

    pub async fn reload(&self) -> Result<(), String> {
        let _op_guard = self.store_ops.write().await;
        if self.migration.lock().unwrap().closing {
            return Err(ERR_STORE_BUSY.to_string());
        }
        let cfg = self.load_config();
        let s = self
            .open_store_with_retention(&cfg, DEFAULT_BUILTIN_METRIC_RETENTION_DAYS)
            .await?;
        let driver = s.driver();
        let old = {
            let mut g = self.store.write().unwrap();
            g.replace(s)
        };
        {
            let mut fp = self.fingerprint.write().unwrap();
            *fp = target_fingerprint(&cfg);
        }
        self.reset_runtime_status(driver.as_str());
        if let Some(old_store) = old {
            if let Err(e) = old_store.close().await {
                log::error(
                    "metricstore",
                    &format!("Failed to close previous metric store on reload: {e}"),
                );
            }
        }
        log::info(
            "metricstore",
            &format!("Metric store reloaded successfully (driver={})", driver.as_str()),
        );
        Ok(())
    }

    pub async fn test_connection(&self, cfg: &MetricStoreConfig) -> Result<(), String> {
        let metric_cfg = self.build_metric_config(cfg, false)?;
        let s = MetricStore::open(metric_cfg).await?;
        let res = s.ping().await;
        let _ = s.close().await;
        res
    }

    pub async fn close(&self) -> Result<(), String> {
        self.stop_store_migration_for_close().await?;
        let _op_guard = self.store_ops.write().await;
        let old = {
            let mut g = self.store.write().unwrap();
            g.take()
        };
        {
            let mut fp = self.fingerprint.write().unwrap();
            fp.clear();
        }
        self.reset_runtime_status("");
        if let Some(s) = old {
            s.close().await?;
        }
        Ok(())
    }

    pub fn get_store(&self) -> Option<Arc<MetricStore>> {
        self.store.read().unwrap().clone()
    }

    pub fn require_store(&self) -> Result<Arc<MetricStore>, String> {
        self.get_store()
            .ok_or_else(|| ERR_STORE_NOT_INITIALIZED.to_string())
    }

    pub async fn get_retention_summary(&self) -> Result<RetentionSummary, String> {
        let s = self.require_store()?;
        let defs = s.list_metrics().await?;
        if defs.is_empty() {
            return Ok(RetentionSummary::default());
        }
        let mut summary = RetentionSummary {
            all_positive: true,
            max_days: 0,
        };
        for def in defs {
            if def.retention_days <= 0 {
                summary.all_positive = false;
            }
            if def.retention_days > summary.max_days {
                summary.max_days = def.retention_days;
            }
        }
        Ok(summary)
    }

    // ---- Deletion guards ----

    pub fn block_entity_writes(&self, entity_id: &str) {
        if entity_id.is_empty() {
            return;
        }
        self.guards
            .write()
            .unwrap()
            .entities
            .insert(entity_id.to_string());
    }

    pub fn unblock_entity_writes(&self, entity_id: &str) {
        self.guards.write().unwrap().entities.remove(entity_id);
    }

    pub fn entity_writes_blocked(&self, entity_id: &str) -> bool {
        self.guards.read().unwrap().entities.contains(entity_id)
    }

    pub fn block_ping_task_writes(&self, task_ids: &[u64]) {
        let mut g = self.guards.write().unwrap();
        for &id in task_ids {
            g.ping_tasks.insert(id);
        }
    }

    pub fn unblock_ping_task_writes(&self, task_ids: &[u64]) {
        let mut g = self.guards.write().unwrap();
        for &id in task_ids {
            g.ping_tasks.remove(&id);
        }
    }

    pub fn ping_task_writes_blocked(&self, task_id: u64) -> bool {
        self.guards.read().unwrap().ping_tasks.contains(&task_id)
    }

    pub fn block_ping_assignment_writes(&self, assignments: &[PingAssignment]) {
        let mut g = self.guards.write().unwrap();
        for a in assignments {
            if !a.client.is_empty() && a.task_id != 0 {
                g.ping_assignments.insert(a.clone());
            }
        }
    }

    pub fn unblock_ping_assignment_writes(&self, assignments: &[PingAssignment]) {
        let mut g = self.guards.write().unwrap();
        for a in assignments {
            g.ping_assignments.remove(a);
        }
    }

    pub fn ping_assignment_writes_blocked(&self, assignment: &PingAssignment) -> bool {
        self.guards
            .read()
            .unwrap()
            .ping_assignments
            .contains(assignment)
    }

    fn delete_report_traffic_state(&self, entity_id: &str) {
        self.traffic_states.lock().unwrap().remove(entity_id);
    }

    fn clear_report_traffic_states(&self) {
        self.traffic_states.lock().unwrap().clear();
    }

    // ---- Report & Ping Batcher ----

    pub fn start_report_batcher(self: &Arc<Self>) {
        let mut guard = self.batcher.lock().unwrap();
        if guard.is_some() {
            return;
        }
        let (report_tx, mut report_rx) = mpsc::channel::<v2::Report>(REPORT_BATCH_QUEUE_SIZE);
        let (ping_tx, mut ping_rx) = mpsc::channel::<PingBatchItem>(PING_BATCH_QUEUE_SIZE);
        let (control_tx, mut control_rx) = mpsc::channel::<BatchControl>(8);
        let flush_nudge = Arc::new(Notify::new());
        let handle = Arc::new(BatcherHandle {
            report_tx,
            ping_tx,
            control_tx,
            flush_nudge: flush_nudge.clone(),
            stopping: AtomicBool::new(false),
            queued_reports: AtomicI64::new(0),
            report_inflight: AtomicI64::new(0),
            ping_inflight: AtomicI64::new(0),
        });
        *guard = Some(handle.clone());
        drop(guard);

        let svc = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(REPORT_BATCH_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut pending: Vec<v2::Report> = Vec::new();

            loop {
                tokio::select! {
                    biased;
                    Some(ctrl) = control_rx.recv() => {
                        match ctrl {
                            BatchControl::Flush(done) => {
                                drain_pings_and_write(&svc, &mut ping_rx, None).await;
                                drain_reports(&mut report_rx, &handle, &mut pending);
                                let res = write_pending_reports(&svc, &mut pending).await;
                                let _ = done.send(res);
                            }
                            BatchControl::Stop(done) => {
                                // Drain all queued and in-flight reports/pings before shutting down
                                // (matches Go StopReportBatcher idle loop).
                                let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                                let mut first_err: Option<String> = None;
                                loop {
                                    let mut did_work = false;
                                    while let Ok(first_ping) = ping_rx.try_recv() {
                                        did_work = true;
                                        drain_pings_and_write(&svc, &mut ping_rx, Some(first_ping)).await;
                                    }
                                    let before = pending.len();
                                    drain_reports(&mut report_rx, &handle, &mut pending);
                                    if pending.len() > before || !pending.is_empty() {
                                        did_work = true;
                                        if let Err(e) = write_pending_reports(&svc, &mut pending).await {
                                            if first_err.is_none() {
                                                first_err = Some(e);
                                            }
                                            // Avoid infinite spin if underlying store is unrecoverable.
                                            pending.clear();
                                        }
                                    }
                                    let inflight = handle.report_inflight.load(Ordering::SeqCst)
                                        + handle.ping_inflight.load(Ordering::SeqCst);
                                    if !did_work && inflight <= 0 {
                                        break;
                                    }
                                    if tokio::time::Instant::now() >= deadline {
                                        if first_err.is_none() {
                                            first_err = Some("metric report batcher stop timed out".to_string());
                                        }
                                        break;
                                    }
                                    tokio::time::sleep(Duration::from_millis(5)).await;
                                }
                                let _ = done.send(match first_err {
                                    Some(e) => Err(e),
                                    None => Ok(()),
                                });
                                return;
                            }
                        }
                    }
                    Some(first_ping) = ping_rx.recv() => {
                        drain_pings_and_write(&svc, &mut ping_rx, Some(first_ping)).await;
                    }
                    _ = flush_nudge.notified() => {
                        drain_reports(&mut report_rx, &handle, &mut pending);
                        if let Err(e) = write_pending_reports(&svc, &mut pending).await {
                            log::error("metricstore", &format!("failed to flush metric report batch: {e}"));
                        }
                    }
                    _ = ticker.tick() => {
                        drain_reports(&mut report_rx, &handle, &mut pending);
                        if let Err(e) = write_pending_reports(&svc, &mut pending).await {
                            log::error("metricstore", &format!("failed to flush metric report batch: {e}"));
                        }
                    }
                }
            }
        });
    }

    pub async fn stop_report_batcher(&self) -> Result<(), String> {
        let handle = {
            let mut g = self.batcher.lock().unwrap();
            let Some(h) = g.take() else {
                return Ok(());
            };
            h.stopping.store(true, Ordering::SeqCst);
            h
        };
        let (tx, rx) = oneshot::channel();
        if handle.control_tx.send(BatchControl::Stop(tx)).await.is_err() {
            return Ok(());
        }
        rx.await.unwrap_or(Ok(()))
    }

    pub async fn flush_report_batch(&self) -> Result<(), String> {
        let handle = { self.batcher.lock().unwrap().clone() };
        let Some(h) = handle else {
            return Ok(());
        };
        if h.stopping.load(Ordering::SeqCst) {
            return Err("metric report batcher is stopped".to_string());
        }
        let (tx, rx) = oneshot::channel();
        h.control_tx
            .send(BatchControl::Flush(tx))
            .await
            .map_err(|_| "metric report batcher is stopped".to_string())?;
        rx.await
            .map_err(|_| "metric report batcher is stopped".to_string())?
    }

    pub async fn write_report(&self, mut report: v2::Report) -> Result<v2::Report, String> {
        if report.uuid.is_empty() {
            return Err("report UUID is required".to_string());
        }
        if report.updated_at.timestamp() == 0 && report.updated_at.timestamp_subsec_nanos() == 0 {
            return Err("report receive time is required".to_string());
        }
        if self.entity_writes_blocked(&report.uuid) {
            return Err(ERR_METRIC_WRITE_BLOCKED.to_string());
        }
        if self.get_store().is_none() {
            return Err("metric store not enabled".to_string());
        }
        report.updated_at = report.updated_at.with_timezone(&Utc);

        let handle = self.batcher.lock().unwrap().clone();
        if let Some(h) = handle {
            let _inflight = InflightGuard::enter(&h.report_inflight);
            if !h.stopping.load(Ordering::SeqCst) {
                let queued = h.queued_reports.fetch_add(1, Ordering::Relaxed) + 1;
                if h.report_tx.send(report.clone()).await.is_ok() {
                    if queued as usize * 4 >= REPORT_BATCH_QUEUE_SIZE * 3 {
                        h.flush_nudge.notify_one();
                    }
                    return Ok(report);
                } else {
                    h.queued_reports.fetch_sub(1, Ordering::Relaxed);
                }
            }
        }

        let saved = self.write_report_batch(&[report]).await?;
        saved
            .into_iter()
            .next()
            .ok_or_else(|| ERR_METRIC_WRITE_BLOCKED.to_string())
    }

    pub async fn write_ping_record(&self, rec: PingRecord) -> Result<(), String> {
        let assignment = PingAssignment {
            client: rec.client.clone(),
            task_id: rec.task_id,
        };
        if self.entity_writes_blocked(&rec.client)
            || self.ping_task_writes_blocked(rec.task_id)
            || self.ping_assignment_writes_blocked(&assignment)
        {
            return Err(ERR_METRIC_WRITE_BLOCKED.to_string());
        }
        let handle = self.batcher.lock().unwrap().clone();
        if let Some(h) = handle {
            let _inflight = InflightGuard::enter(&h.ping_inflight);
            if !h.stopping.load(Ordering::SeqCst) {
                let (tx, rx) = oneshot::channel();
                if h.ping_tx
                    .send(PingBatchItem {
                        rec: rec.clone(),
                        done: tx,
                    })
                    .await
                    .is_ok()
                {
                    drop(_inflight);
                    match rx.await {
                        Ok(res) => return res,
                        Err(_) => {
                            // Worker exited before draining this item; fall through to direct write.
                        }
                    }
                }
            }
        }
        self.write_ping_records(&[rec]).await
    }

    async fn write_report_batch(&self, reports: &[v2::Report]) -> Result<Vec<v2::Report>, String> {
        if reports.is_empty() {
            return Ok(Vec::new());
        }
        let mut filtered: Vec<v2::Report> = reports
            .iter()
            .filter(|r| !self.entity_writes_blocked(&r.uuid))
            .cloned()
            .collect();
        if filtered.is_empty() {
            return Ok(Vec::new());
        }
        let _op_guard = self.store_ops.read().await;
        filtered.retain(|r| !self.entity_writes_blocked(&r.uuid));
        if filtered.is_empty() {
            return Ok(Vec::new());
        }
        let s = self
            .get_store()
            .ok_or_else(|| "metric store not enabled".to_string())?;

        let mut points: Vec<Point> = Vec::with_capacity(filtered.len() * 20);
        let mut pending_states: HashMap<String, ReportTrafficValues> = HashMap::new();

        for report in &mut filtered {
            let mut values = if let Some(v) = pending_states.get(&report.uuid) {
                v.clone()
            } else {
                self.traffic_states
                    .lock()
                    .unwrap()
                    .get(&report.uuid)
                    .cloned()
                    .unwrap_or_default()
            };

            if !values.initialized {
                if let Ok(Some((total_up, up_time))) =
                    latest_report_counter(&s, METRIC_NET_TOTAL_UP, &report.uuid, report.updated_at)
                        .await
                {
                    values.total_up = total_up;
                    values.has_up = true;
                    if values.timestamp.map_or(true, |t| up_time > t) {
                        values.timestamp = Some(up_time);
                    }
                }
                if let Ok(Some((total_down, down_time))) = latest_report_counter(
                    &s,
                    METRIC_NET_TOTAL_DOWN,
                    &report.uuid,
                    report.updated_at,
                )
                .await
                {
                    values.total_down = total_down;
                    values.has_down = true;
                    if values.timestamp.map_or(true, |t| down_time > t) {
                        values.timestamp = Some(down_time);
                    }
                }
                values.initialized = true;
            }

            if let Some(prev_ts) = values.timestamp {
                if report.updated_at <= prev_ts {
                    report.updated_at = prev_ts + ChronoDuration::nanoseconds(1);
                }
            }
            let elapsed = values
                .timestamp
                .map(|prev_ts| report.updated_at - prev_ts)
                .unwrap_or_else(ChronoDuration::zero);
            let agent_restart = values.has_uptime && report.uptime < values.uptime;

            let traffic_up = if values.has_up && !agent_restart {
                report_traffic_counter_delta(
                    report.network.total_up,
                    values.total_up,
                    report.network.up,
                    elapsed,
                )
            } else {
                0
            };
            let traffic_down = if values.has_down && !agent_restart {
                report_traffic_counter_delta(
                    report.network.total_down,
                    values.total_down,
                    report.network.down,
                    elapsed,
                )
            } else {
                0
            };

            points.extend(report_metric_points(report, traffic_up, traffic_down));
            values.timestamp = Some(report.updated_at);
            values.has_up = true;
            values.total_up = report.network.total_up;
            values.has_down = true;
            values.total_down = report.network.total_down;
            values.has_uptime = true;
            values.uptime = report.uptime;
            pending_states.insert(report.uuid.clone(), values);
        }

        s.write_batch(&points).await?;
        {
            let mut map = self.traffic_states.lock().unwrap();
            for (uuid, val) in pending_states {
                map.insert(uuid, val);
            }
        }
        Ok(filtered)
    }

    async fn write_ping_records(&self, records: &[PingRecord]) -> Result<(), String> {
        if records.is_empty() {
            return Ok(());
        }
        let mut filtered: Vec<PingRecord> = records
            .iter()
            .filter(|rec| {
                let assignment = PingAssignment {
                    client: rec.client.clone(),
                    task_id: rec.task_id,
                };
                !self.entity_writes_blocked(&rec.client)
                    && !self.ping_task_writes_blocked(rec.task_id)
                    && !self.ping_assignment_writes_blocked(&assignment)
            })
            .cloned()
            .collect();
        if filtered.is_empty() {
            return Err(ERR_METRIC_WRITE_BLOCKED.to_string());
        }
        let _op_guard = self.store_ops.read().await;
        filtered.retain(|rec| {
            let assignment = PingAssignment {
                client: rec.client.clone(),
                task_id: rec.task_id,
            };
            !self.entity_writes_blocked(&rec.client)
                && !self.ping_task_writes_blocked(rec.task_id)
                && !self.ping_assignment_writes_blocked(&assignment)
        });
        if filtered.is_empty() {
            return Err(ERR_METRIC_WRITE_BLOCKED.to_string());
        }
        let s = self
            .get_store()
            .ok_or_else(|| "metric store not enabled".to_string())?;
        let include_loss = s.driver() != Driver::SQLite;
        let mut points = Vec::with_capacity(filtered.len() * 2);
        for rec in &filtered {
            points.extend(ping_metric_points(rec, include_loss));
        }
        s.write_batch(&points).await
    }

    // ---- Queries ----

    pub async fn get_records_by_client_and_time_for_load_type_max_points(
        &self,
        client_uuid: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        load_type: &str,
        max_points: usize,
    ) -> Result<Vec<Record>, String> {
        let s = self.require_store()?;
        let metric_names = record_metric_names_for_load_type(load_type);
        get_records_by_client_and_time_from_series(
            &s,
            client_uuid,
            start,
            end,
            metric_names,
            record_client_max_points(max_points),
        )
        .await
    }

    pub async fn get_records_by_time_for_load_type_max_points(
        &self,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        load_type: &str,
        max_points: usize,
    ) -> Result<Vec<Record>, String> {
        let s = self.require_store()?;
        let metric_names = record_metric_names_for_load_type(load_type);
        let interval = record_series_interval(&s, start, end, Utc::now(), 500);
        let entity_ids = list_record_entity_ids(&s, start, end, interval, metric_names).await?;
        let per_entity = record_per_entity_max_points(max_points, entity_ids.len());
        let mut records = Vec::new();
        for entity_id in entity_ids {
            let items = get_records_by_client_and_time_from_series(
                &s,
                &entity_id,
                start,
                end,
                metric_names,
                per_entity,
            )
            .await?;
            records.extend(items);
        }
        sort_records(&mut records);
        Ok(records)
    }

    pub async fn get_traffic_records_by_client_and_time(
        &self,
        client_uuid: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> Result<Vec<Record>, String> {
        let s = self.require_store()?;
        get_records_by_client_and_time_from_series(
            &s,
            client_uuid,
            start,
            end,
            &[
                METRIC_NET_TOTAL_UP,
                METRIC_NET_TOTAL_DOWN,
                METRIC_TRAFFIC_UP,
                METRIC_TRAFFIC_DOWN,
            ],
            500,
        )
        .await
    }

    pub async fn get_traffic_records_by_clients_and_time(
        &self,
        client_uuids: &[String],
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> Result<
        (
            Vec<DashboardTrafficRecord>,
            HashMap<String, DashboardTrafficRecord>,
        ),
        String,
    > {
        let s = self.require_store()?;
        if end < start {
            return Err("traffic metric range end precedes start".to_string());
        }
        let requested: HashSet<&str> = client_uuids
            .iter()
            .map(String::as_str)
            .filter(|id| !id.is_empty())
            .collect();
        if requested.is_empty() {
            return Ok((Vec::new(), HashMap::new()));
        }

        let now = Utc::now();
        let interval = record_series_interval(&s, start, end, now, 500);
        let traffic_metrics = [
            METRIC_NET_TOTAL_UP,
            METRIC_NET_TOTAL_DOWN,
            METRIC_TRAFFIC_UP,
            METRIC_TRAFFIC_DOWN,
        ];
        let queries: Vec<AggregateQuery> = traffic_metrics
            .iter()
            .map(|&name| AggregateQuery {
                query: Query {
                    metric_name: name.to_string(),
                    entity_id: String::new(),
                    start,
                    end,
                    tags: BTreeMap::new(),
                    order: Order::Asc,
                    limit: 0,
                    offset: 0,
                },
                aggregation: record_metric_aggregation(name),
                interval,
                preserve_series: true,
                omit_tags: true,
                bucket_limit: 0,
                bucket_offset: 0,
            })
            .collect();
        let series = s.dashboard_series_batch(&queries, now).await?;
        let mut record_map: HashMap<(String, i64), DashboardTrafficRecord> = HashMap::new();
        for (idx, points) in series.into_iter().enumerate() {
            let metric_name = traffic_metrics[idx];
            for point in points {
                if !requested.contains(point.entity_id.as_str()) {
                    continue;
                }
                let key = (point.entity_id.clone(), point.bucket.timestamp());
                let entry = record_map.entry(key).or_insert_with(|| DashboardTrafficRecord {
                    client: point.entity_id.clone(),
                    time: point.bucket.with_timezone(&Utc),
                    ..Default::default()
                });
                apply_dashboard_traffic_metric_value(entry, metric_name, point.value);
            }
        }

        let mut baselines: HashMap<String, DashboardTrafficRecord> = HashMap::new();
        let baseline_start =
            start - ChronoDuration::from_std(interval).unwrap_or_else(|_| ChronoDuration::seconds(60));
        let baseline_end = start - ChronoDuration::nanoseconds(1);
        let baseline_metrics = [METRIC_NET_TOTAL_UP, METRIC_NET_TOTAL_DOWN];
        let baseline_queries: Vec<AggregateQuery> = baseline_metrics
            .iter()
            .map(|&name| AggregateQuery {
                query: Query {
                    metric_name: name.to_string(),
                    entity_id: String::new(),
                    start: baseline_start,
                    end: baseline_end,
                    tags: BTreeMap::new(),
                    order: Order::Asc,
                    limit: 0,
                    offset: 0,
                },
                aggregation: Aggregation::Last,
                interval,
                preserve_series: true,
                omit_tags: true,
                bucket_limit: 0,
                bucket_offset: 0,
            })
            .collect();
        let baseline_series = s.dashboard_series_batch(&baseline_queries, now).await?;
        for (idx, points) in baseline_series.into_iter().enumerate() {
            let metric_name = baseline_metrics[idx];
            for point in points {
                if !requested.contains(point.entity_id.as_str()) {
                    continue;
                }
                let entry = baselines
                    .entry(point.entity_id.clone())
                    .or_insert_with(|| DashboardTrafficRecord {
                        client: point.entity_id.clone(),
                        time: DateTime::UNIX_EPOCH,
                        ..Default::default()
                    });
                if point.bucket > entry.time {
                    entry.time = point.bucket.with_timezone(&Utc);
                }
                apply_dashboard_traffic_metric_value(entry, metric_name, point.value);
            }
        }

        let missing: Vec<String> = requested
            .iter()
            .filter(|&&cid| !baselines.contains_key(cid))
            .map(|&cid| cid.to_string())
            .collect();
        if !missing.is_empty() {
            let fallback = self.get_latest_traffic_before(&missing, start).await?;
            for (cid, rec) in fallback {
                baselines.insert(
                    cid.clone(),
                    DashboardTrafficRecord {
                        client: cid,
                        time: rec.time,
                        net_total_up: rec.net_total_up,
                        net_total_down: rec.net_total_down,
                        ..Default::default()
                    },
                );
            }
        }

        let mut records: Vec<DashboardTrafficRecord> = record_map.into_values().collect();
        records.sort_by(|a, b| a.client.cmp(&b.client).then_with(|| a.time.cmp(&b.time)));
        Ok((records, baselines))
    }

    pub async fn get_latest_traffic_before(
        &self,
        entity_ids: &[String],
        before: DateTime<Utc>,
    ) -> Result<HashMap<String, Record>, String> {
        let s = self.require_store()?;
        let mut result = HashMap::with_capacity(entity_ids.len());
        for entity_id in entity_ids {
            if entity_id.is_empty() {
                continue;
            }
            let up_opt = latest_report_counter(&s, METRIC_NET_TOTAL_UP, entity_id, before).await?;
            let down_opt =
                latest_report_counter(&s, METRIC_NET_TOTAL_DOWN, entity_id, before).await?;
            if up_opt.is_none() && down_opt.is_none() {
                continue;
            }
            result.insert(
                entity_id.clone(),
                Record {
                    client: entity_id.clone(),
                    time: before.with_timezone(&Utc) - ChronoDuration::nanoseconds(1),
                    net_total_up: up_opt.map(|v| v.0).unwrap_or(0),
                    net_total_down: down_opt.map(|v| v.0).unwrap_or(0),
                    ..Default::default()
                },
            );
        }
        Ok(result)
    }

    pub async fn get_gpu_records_by_client_and_time(
        &self,
        client_uuid: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> Result<Vec<GpuRecord>, String> {
        let s = self.require_store()?;
        let now = Utc::now();
        let raw_interval = ping_query_interval(end - start, 4000);
        let interval = s
            .compatible_series_interval_for_metric(METRIC_GPU_DEVICE_USAGE, start, now, raw_interval)
            .await;
        let mut record_map: HashMap<(String, i32, i64), GpuRecord> = HashMap::new();
        for &metric_name in GPU_DEVICE_RECORD_METRIC_NAMES {
            let Ok(points) = s
                .series(
                    &AggregateQuery {
                        query: Query {
                            metric_name: metric_name.to_string(),
                            entity_id: client_uuid.to_string(),
                            start,
                            end,
                            tags: BTreeMap::new(),
                            order: Order::Asc,
                            limit: 0,
                            offset: 0,
                        },
                        aggregation: Aggregation::Avg,
                        interval,
                        preserve_series: true,
                        omit_tags: false,
                        bucket_limit: 0,
                        bucket_offset: 0,
                    },
                    now,
                )
                .await
            else {
                continue;
            };
            for p in points {
                let entity_id = if p.entity_id.is_empty() {
                    client_uuid.to_string()
                } else {
                    p.entity_id
                };
                let device_index = p
                    .tags
                    .get("device_index")
                    .and_then(|v| v.parse::<i32>().ok())
                    .unwrap_or(0);
                let device_name = p
                    .tags
                    .get("device_name")
                    .cloned()
                    .unwrap_or_default();
                let key = (entity_id.clone(), device_index, p.bucket.timestamp());
                let rec = record_map.entry(key).or_insert_with(|| GpuRecord {
                    client: entity_id,
                    time: p.bucket.with_timezone(&Utc),
                    device_index,
                    device_name: device_name.clone(),
                    mem_total: 0,
                    mem_used: 0,
                    utilization: 0.0,
                    temperature: 0,
                });
                if rec.device_name.is_empty() && !device_name.is_empty() {
                    rec.device_name = device_name;
                }
                match metric_name {
                    METRIC_GPU_DEVICE_USAGE => rec.utilization = p.value as f32,
                    METRIC_GPU_MEM => rec.mem_used = p.value as i64,
                    METRIC_GPU_MEM_TOTAL => rec.mem_total = p.value as i64,
                    METRIC_GPU_TEMP => rec.temperature = p.value as i32,
                    _ => {}
                }
            }
        }
        let mut records: Vec<GpuRecord> = record_map.into_values().collect();
        records.sort_by(|a, b| {
            a.time
                .cmp(&b.time)
                .then_with(|| a.client.cmp(&b.client))
                .then_with(|| a.device_index.cmp(&b.device_index))
        });
        Ok(records)
    }

    pub async fn get_ping_records(
        &self,
        client_uuid: &str,
        task_id: i64,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> Result<Vec<PingRecord>, String> {
        let s = self.require_store()?;
        let mut tags = BTreeMap::new();
        if task_id >= 0 {
            tags.insert("task_id".to_string(), task_id.to_string());
        }
        let now = Utc::now();
        let raw_interval = ping_query_interval(end - start, 4000);
        let interval = s
            .compatible_series_interval_for_metric(METRIC_PING_LATENCY, start, now, raw_interval)
            .await;
        let points = s
            .series(
                &AggregateQuery {
                    query: Query {
                        metric_name: METRIC_PING_LATENCY.to_string(),
                        entity_id: client_uuid.to_string(),
                        start,
                        end,
                        tags,
                        order: Order::Asc,
                        limit: 0,
                        offset: 0,
                    },
                    aggregation: Aggregation::Last,
                    interval,
                    preserve_series: true,
                    omit_tags: false,
                    bucket_limit: 0,
                    bucket_offset: 0,
                },
                now,
            )
            .await?;
        let mut records: Vec<PingRecord> = points
            .into_iter()
            .map(|p| {
                let tid = p
                    .tags
                    .get("task_id")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                PingRecord {
                    client: p.entity_id,
                    task_id: tid,
                    time: p.bucket.with_timezone(&Utc),
                    value: p.value,
                }
            })
            .collect();
        records.sort_by(|a, b| b.time.cmp(&a.time));
        Ok(records)
    }

    pub async fn query_ping_loss_stats(
        &self,
        client_uuid: &str,
        task_id: u64,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> Result<PingLossStats, String> {
        let s = self.require_store()?;
        let interval = s
            .compatible_series_interval_for_metric(METRIC_PING_LOSS, start, end, Duration::from_secs(60))
            .await;
        let mut tags = BTreeMap::new();
        tags.insert("task_id".to_string(), task_id.to_string());
        let points = s
            .series(
                &AggregateQuery {
                    query: Query {
                        metric_name: METRIC_PING_LOSS.to_string(),
                        entity_id: client_uuid.to_string(),
                        start,
                        end,
                        tags,
                        order: Order::Asc,
                        limit: 0,
                        offset: 0,
                    },
                    aggregation: Aggregation::Avg,
                    interval,
                    preserve_series: true,
                    omit_tags: false,
                    bucket_limit: 0,
                    bucket_offset: 0,
                },
                end,
            )
            .await?;
        Ok(ping_loss_stats_from_points(&points))
    }

    pub async fn query_ping_health_stats(
        &self,
        client_uuid: &str,
        task_id: u64,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> Result<PingHealthStats, String> {
        let s = self.require_store()?;
        let window_secs = (end - start).num_seconds().max(1) as u64;
        let window = Duration::from_secs(window_secs);
        let loss_interval = s
            .compatible_series_interval_for_metric(METRIC_PING_LOSS, start, end, Duration::from_secs(60))
            .await;
        let fine_interval = s
            .compatible_series_interval_for_metric(METRIC_PING_LATENCY, start, end, Duration::from_secs(1))
            .await;
        let mut tags = BTreeMap::new();
        tags.insert("task_id".to_string(), task_id.to_string());

        let latency_base = Query {
            metric_name: METRIC_PING_LATENCY.to_string(),
            entity_id: client_uuid.to_string(),
            start,
            end,
            tags: tags.clone(),
            order: Order::Asc,
            limit: 0,
            offset: 0,
        };
        let loss_base = Query {
            metric_name: METRIC_PING_LOSS.to_string(),
            entity_id: client_uuid.to_string(),
            start,
            end,
            tags,
            order: Order::Asc,
            limit: 0,
            offset: 0,
        };

        let mut queries = vec![
            AggregateQuery {
                query: loss_base.clone(),
                aggregation: Aggregation::Avg,
                interval: loss_interval,
                preserve_series: true,
                omit_tags: false,
                bucket_limit: 0,
                bucket_offset: 0,
            },
            AggregateQuery {
                query: latency_base.clone(),
                aggregation: Aggregation::Avg,
                interval: window,
                preserve_series: true,
                omit_tags: false,
                bucket_limit: 0,
                bucket_offset: 0,
            },
            AggregateQuery {
                query: latency_base.clone(),
                aggregation: Aggregation::Min,
                interval: window,
                preserve_series: true,
                omit_tags: false,
                bucket_limit: 0,
                bucket_offset: 0,
            },
            AggregateQuery {
                query: latency_base.clone(),
                aggregation: Aggregation::Max,
                interval: window,
                preserve_series: true,
                omit_tags: false,
                bucket_limit: 0,
                bucket_offset: 0,
            },
        ];
        let loss_window_idx = if window != loss_interval {
            let idx = queries.len();
            queries.push(AggregateQuery {
                query: loss_base,
                aggregation: Aggregation::Avg,
                interval: window,
                preserve_series: true,
                omit_tags: false,
                bucket_limit: 0,
                bucket_offset: 0,
            });
            idx
        } else {
            0
        };
        let fine_idx = if fine_interval != window {
            let idx = queries.len();
            queries.push(AggregateQuery {
                query: latency_base,
                aggregation: Aggregation::Avg,
                interval: fine_interval,
                preserve_series: true,
                omit_tags: false,
                bucket_limit: 0,
                bucket_offset: 0,
            });
            idx
        } else {
            1
        };

        let batched = s.series_batch(&queries, end).await?;
        let loss = ping_loss_stats_from_points(&batched[0]);
        let mut stats = combine_ping_health_stats(
            loss,
            &batched[1],
            &batched[2],
            &batched[3],
            &batched[loss_window_idx],
        );
        let coverage = ping_health_stats_from_latency_points(&batched[fine_idx]);
        stats.first_successful_at = coverage.first_successful_at;
        stats.last_successful_at = coverage.last_successful_at;
        Ok(stats)
    }

    pub async fn query_ping_baseline_candidate(
        &self,
        client_uuid: &str,
        task_id: u64,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> Result<PingBaselineCandidate, String> {
        let s = self.require_store()?;
        let window_secs = (end - start).num_seconds().max(1) as u64;
        let window = Duration::from_secs(window_secs);
        let loss_interval = s
            .compatible_series_interval_for_metric(METRIC_PING_LOSS, start, end, Duration::from_secs(60))
            .await;
        let mut tags = BTreeMap::new();
        tags.insert("task_id".to_string(), task_id.to_string());
        let latency_base = Query {
            metric_name: METRIC_PING_LATENCY.to_string(),
            entity_id: client_uuid.to_string(),
            start,
            end,
            tags: tags.clone(),
            order: Order::Asc,
            limit: 0,
            offset: 0,
        };
        let loss_base = Query {
            metric_name: METRIC_PING_LOSS.to_string(),
            entity_id: client_uuid.to_string(),
            start,
            end,
            tags,
            order: Order::Asc,
            limit: 0,
            offset: 0,
        };

        let initial = s
            .series_batch(
                &[
                    AggregateQuery {
                        query: loss_base.clone(),
                        aggregation: Aggregation::Avg,
                        interval: loss_interval,
                        preserve_series: true,
                        omit_tags: false,
                        bucket_limit: 0,
                        bucket_offset: 0,
                    },
                    AggregateQuery {
                        query: latency_base.clone(),
                        aggregation: Aggregation::Percentile("p50".to_string()),
                        interval: window,
                        preserve_series: true,
                        omit_tags: false,
                        bucket_limit: 0,
                        bucket_offset: 0,
                    },
                ],
                end,
            )
            .await?;
        let loss = ping_loss_stats_from_points(&initial[0]);
        let mut cand = ping_baseline_candidate_from_points(loss, &initial[1]);
        if cand.median_ms > 0.0 || cand.successful == 0 {
            return Ok(cand);
        }

        let interval = s
            .compatible_series_interval_for_metric(METRIC_PING_LATENCY, start, end, Duration::from_secs(1))
            .await;
        let mut fallback = vec![AggregateQuery {
            query: latency_base,
            aggregation: Aggregation::Avg,
            interval,
            preserve_series: true,
            omit_tags: false,
            bucket_limit: 0,
            bucket_offset: 0,
        }];
        let need_loss = interval != loss_interval;
        if need_loss {
            fallback.push(AggregateQuery {
                query: loss_base,
                aggregation: Aggregation::Avg,
                interval,
                preserve_series: true,
                omit_tags: false,
                bucket_limit: 0,
                bucket_offset: 0,
            });
        }
        let fb = s.series_batch(&fallback, end).await?;
        let loss_pts = if need_loss { &fb[1] } else { &initial[0] };
        if let Some(avg) = success_weighted_average(&fb[0], loss_pts) {
            if avg > 0.0 {
                cand.median_ms = round_latency_ms(avg);
            }
        }
        Ok(cand)
    }

    pub fn enqueue_ping_task_cleanup_conn(
        conn: &rusqlite::Connection,
        task_id: u64,
    ) -> Result<(), rusqlite::Error> {
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT OR IGNORE INTO metric_cleanup_jobs
             (kind, entity_id, task_id, client, attempts, last_error, created_at, updated_at)
             VALUES (?1, '', ?2, '', 0, '', ?3, ?3)",
            params![crate::database::models::METRIC_CLEANUP_PING_TASK, task_id as i64, now],
        )?;
        Ok(())
    }

    pub fn enqueue_ping_assignment_cleanup_conn(
        conn: &rusqlite::Connection,
        assignment: &PingAssignment,
    ) -> Result<(), rusqlite::Error> {
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT OR IGNORE INTO metric_cleanup_jobs
             (kind, entity_id, task_id, client, attempts, last_error, created_at, updated_at)
             VALUES (?1, '', ?2, ?3, 0, '', ?4, ?4)",
            params![
                crate::database::models::METRIC_CLEANUP_PING_ASSIGNMENT,
                assignment.task_id as i64,
                assignment.client,
                now
            ],
        )?;
        Ok(())
    }

    // ---- Deletions & Cleanup ----

    pub async fn delete_all_records(&self) -> Result<(), String> {
        let s = self.require_store()?;
        for &metric_name in LOAD_RECORD_METRIC_NAMES
            .iter()
            .chain(GPU_DEVICE_RECORD_METRIC_NAMES.iter())
        {
            if let Err(e) = s
                .delete_series(&Query {
                    metric_name: metric_name.to_string(),
                    ..Default::default()
                })
                .await
            {
                log::error(
                    "metricstore",
                    &format!("Failed to delete metric {metric_name}: {e}"),
                );
            }
        }
        self.clear_report_traffic_states();
        Ok(())
    }

    pub async fn delete_all_ping_records(&self) -> Result<(), String> {
        let s = self.require_store()?;
        for &metric_name in PING_METRIC_NAMES {
            s.delete_series(&Query {
                metric_name: metric_name.to_string(),
                ..Default::default()
            })
            .await
            .map_err(|e| format!("failed to delete ping records: {e}"))?;
        }
        Ok(())
    }

    pub async fn delete_entity(&self, entity_id: &str) -> Result<(), String> {
        let _op_guard = self.store_ops.write().await;
        let s = self.require_store()?;
        s.delete_entity(entity_id)
            .await
            .map_err(|e| format!("failed to delete metric records for entity {entity_id}: {e}"))?;
        self.delete_report_traffic_state(entity_id);
        Ok(())
    }

    pub async fn delete_ping_records_by_task(&self, task_ids: &[u64]) -> Result<(), String> {
        let _op_guard = self.store_ops.write().await;
        let s = self.require_store()?;
        for &id in task_ids {
            let mut tags = BTreeMap::new();
            tags.insert("task_id".to_string(), id.to_string());
            for &metric_name in PING_METRIC_NAMES {
                s.delete_series(&Query {
                    metric_name: metric_name.to_string(),
                    tags: tags.clone(),
                    ..Default::default()
                })
                .await
                .map_err(|e| format!("failed to delete ping records for task {id}: {e}"))?;
            }
        }
        Ok(())
    }

    pub async fn delete_ping_records_by_assignments(
        &self,
        assignments: &[PingAssignment],
    ) -> Result<(), String> {
        if assignments.is_empty() {
            return Ok(());
        }
        let mut unique = HashSet::new();
        for a in assignments {
            if a.client.is_empty() || a.task_id == 0 {
                return Err("ping assignment client and task ID are required".to_string());
            }
            unique.insert(a.clone());
        }
        let _op_guard = self.store_ops.write().await;
        let s = self.require_store()?;
        for a in unique {
            delete_ping_assignment_records(&s, &a.client, &a.task_id.to_string())
                .await
                .map_err(|e| {
                    format!(
                        "failed to delete ping records for client {} task {}: {e}",
                        a.client, a.task_id
                    )
                })?;
        }
        Ok(())
    }

    pub fn delete_metric_data_if_disabled_async(self: &Arc<Self>, metric_name: String) {
        let svc = Arc::clone(self);
        tokio::spawn(async move {
            let Some(s) = svc.get_store() else {
                return;
            };
            if let Ok(Some(def)) = s.get_metric(&metric_name).await {
                if def.retention_days == 0 {
                    if let Err(e) = s
                        .delete_series(&Query {
                            metric_name: metric_name.clone(),
                            ..Default::default()
                        })
                        .await
                    {
                        log::error(
                            "metricstore",
                            &format!("Failed to delete disabled metric {metric_name}: {e}"),
                        );
                    }
                }
            }
        });
    }

    pub async fn process_pending_cleanup_jobs(&self) -> Result<(), String> {
        let _guard = self.cleanup_mu.lock().await;
        let jobs: Vec<MetricCleanupJob> = self.db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, kind, entity_id, task_id, client, attempts, last_error \
                 FROM metric_cleanup_jobs ORDER BY id ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(MetricCleanupJob {
                    id: r.get(0)?,
                    kind: r.get(1)?,
                    entity_id: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    task_id: r.get::<_, Option<i64>>(3)?.unwrap_or(0).max(0) as u64,
                    client: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                    attempts: r.get::<_, Option<i32>>(5)?.unwrap_or(0),
                    last_error: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })?;

        let mut errs = Vec::new();
        for job in jobs {
            match job.kind.as_str() {
                "entity" => self.block_entity_writes(&job.entity_id),
                "ping_task" => self.block_ping_task_writes(&[job.task_id]),
                "ping_assignment" => self.block_ping_assignment_writes(&[PingAssignment {
                    client: job.client.clone(),
                    task_id: job.task_id,
                }]),
                _ => {}
            }
            let exec_res = match job.kind.as_str() {
                "entity" => self.delete_entity(&job.entity_id).await,
                "ping_task" => self.delete_ping_records_by_task(&[job.task_id]).await,
                "ping_assignment" => {
                    self.delete_ping_records_by_assignments(&[PingAssignment {
                        client: job.client.clone(),
                        task_id: job.task_id,
                    }])
                    .await
                }
                other => Err(format!("unsupported metric cleanup kind {other:?}")),
            };
            if let Err(e) = exec_res {
                let _ = self.db.with_conn(|conn| {
                    conn.execute(
                        "UPDATE metric_cleanup_jobs SET attempts = attempts + 1, last_error = ?1 WHERE id = ?2",
                        params![e, job.id],
                    )?;
                    Ok(())
                });
                errs.push(format!("metric cleanup job {}: {e}", job.id));
                continue;
            }
            if let Err(e) = self.db.with_conn(|conn| {
                conn.execute("DELETE FROM metric_cleanup_jobs WHERE id = ?1", params![job.id])?;
                Ok(())
            }) {
                errs.push(format!("remove completed metric cleanup job {}: {e}", job.id));
                continue;
            }
            if job.kind == "ping_assignment" {
                self.unblock_ping_assignment_writes(&[PingAssignment {
                    client: job.client,
                    task_id: job.task_id,
                }]);
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }

    pub async fn cleanup_orphaned_data(
        &self,
        valid_entities: &HashSet<String>,
        valid_ping_assignments: &HashMap<u64, HashSet<String>>,
    ) -> Result<OrphanCleanupResult, String> {
        let _op_guard = self.store_ops.write().await;
        let s = self.require_store()?;
        let mut result = OrphanCleanupResult::default();
        let entity_ids = s.all_entity_ids().await?;
        for entity_id in entity_ids {
            if valid_entities.contains(&entity_id) {
                continue;
            }
            s.delete_entity(&entity_id).await?;
            self.delete_report_traffic_state(&entity_id);
            result.entities += 1;
        }

        let mut orphan_task_tags: HashSet<String> = HashSet::new();
        let mut orphan_assignments: HashSet<EntityTagValue> = HashSet::new();
        for &metric_name in PING_METRIC_NAMES {
            let pairs = s.metric_entity_tag_values(metric_name, "task_id").await?;
            for pair in pairs {
                if let Ok(task_id) = pair.tag_value.parse::<u64>() {
                    if let Some(assigned_clients) = valid_ping_assignments.get(&task_id) {
                        if !assigned_clients.contains(&pair.entity_id) {
                            orphan_assignments.insert(pair);
                        }
                        continue;
                    }
                }
                orphan_task_tags.insert(pair.tag_value);
            }
        }
        for task_tag in &orphan_task_tags {
            let mut tags = BTreeMap::new();
            tags.insert("task_id".to_string(), task_tag.clone());
            for &metric_name in PING_METRIC_NAMES {
                s.delete_series(&Query {
                    metric_name: metric_name.to_string(),
                    tags: tags.clone(),
                    ..Default::default()
                })
                .await?;
            }
            result.ping_tasks += 1;
        }
        for assignment in orphan_assignments {
            if orphan_task_tags.contains(&assignment.tag_value) {
                continue;
            }
            delete_ping_assignment_records(&s, &assignment.entity_id, &assignment.tag_value)
                .await?;
            result.ping_assignments += 1;
        }
        Ok(result)
    }

    // ---- Maintenance, Compaction & Backup ----

    pub fn get_runtime_status(&self) -> RuntimeStatus {
        self.runtime_status.read().unwrap().clone()
    }

    fn reset_runtime_status(&self, driver: &str) {
        let mut g = self.runtime_status.write().unwrap();
        *g = RuntimeStatus {
            driver: driver.to_string(),
            ..Default::default()
        };
    }

    pub async fn compact_step(&self, now: DateTime<Utc>) -> Result<(usize, bool), String> {
        let Ok(_compact_guard) = self.compact_ops.try_lock() else {
            return Err(ERR_COMPACT_IN_PROGRESS.to_string());
        };
        let _op_guard = self.store_ops.read().await;
        let s = self.require_store()?;

        let checkpoint_retried = self.retry_metric_wal_checkpoint(&s, Utc::now()).await;
        let defs: Vec<Definition> = s
            .list_metrics()
            .await?
            .into_iter()
            .filter(|d| !s.is_virtual_metric(&d.name))
            .collect();

        if defs.is_empty() {
            *self.compact_at.lock().unwrap() = 0;
            let cycle_err = self
                .finish_compact_cycle(&s, now, !checkpoint_retried)
                .await
                .err();
            self.finish_empty_compact_cycle(s.driver().as_str(), cycle_err.as_deref(), Utc::now());
            return match cycle_err {
                Some(e) => Err(e),
                None => Ok((0, true)),
            };
        }

        let (idx, cycle_completed) = {
            let mut at = self.compact_at.lock().unwrap();
            if *at >= defs.len() {
                *at = 0;
            }
            let cur = *at;
            *at = (*at + 1) % defs.len();
            (cur, *at == 0)
        };

        let metric_name = defs[idx].name.clone();
        self.begin_compact_step(s.driver().as_str(), &metric_name, idx, defs.len(), Utc::now());

        let (written, mut compact_err) = match s.compact_metric(&metric_name, now).await {
            Ok(w) => {
                self.clear_digest_handoff_deferred(&metric_name);
                (w as usize, None)
            }
            Err(e) => (0, Some(format!("compact metric {metric_name:?}: {e}"))),
        };

        if !cycle_completed {
            if !checkpoint_retried {
                self.checkpoint_large_metric_wal(&s).await;
            }
            self.finish_compact_step(written, false, compact_err.as_deref(), Utc::now());
            return match compact_err {
                Some(e) => Err(e),
                None => Ok((written, false)),
            };
        }

        if let Err(e) = self.finish_compact_cycle(&s, now, !checkpoint_retried).await {
            compact_err = Some(match compact_err {
                Some(prev) => format!("{prev}; {e}"),
                None => e,
            });
        }
        self.finish_compact_step(written, true, compact_err.as_deref(), Utc::now());
        match compact_err {
            Some(e) => Err(e),
            None => Ok((written, true)),
        }
    }

    async fn finish_compact_cycle(
        &self,
        s: &MetricStore,
        now: DateTime<Utc>,
        allow_checkpoint: bool,
    ) -> Result<(), String> {
        let mut errs = Vec::new();
        if let Err(e) = s.cleanup_expired(now).await {
            errs.push(format!("clean up expired raw metrics: {e}"));
        }
        if s.driver() == Driver::SQLite && allow_checkpoint && !self.checkpoint_is_pending() {
            if let Ok(files) = s.sqlite_files().await {
                if files.wal > 0 {
                    let res = s.checkpoint_wal().await;
                    self.record_checkpoint_result(
                        s.driver().as_str(),
                        res.as_ref().err().map(String::as_str),
                        Utc::now(),
                    );
                    if let Err(e) = res {
                        log::warn(
                            "metricstore",
                            &format!("Failed to truncate metric WAL after compaction: {e}"),
                        );
                    }
                }
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }

    async fn checkpoint_large_metric_wal(&self, s: &MetricStore) {
        if s.driver() != Driver::SQLite || self.checkpoint_is_pending() {
            return;
        }
        let Ok(files) = s.sqlite_files().await else {
            return;
        };
        if files.wal < METRIC_WAL_CHECKPOINT_LIMIT {
            return;
        }
        let res = s.checkpoint_wal().await;
        self.record_checkpoint_result(
            s.driver().as_str(),
            res.as_ref().err().map(String::as_str),
            Utc::now(),
        );
    }

    async fn retry_metric_wal_checkpoint(&self, s: &MetricStore, at: DateTime<Utc>) -> bool {
        let (pending, quick_due, full_due) = {
            let g = self.runtime_status.read().unwrap();
            if !g.checkpoint_pending {
                (false, false, false)
            } else {
                let qd = g.checkpoint_quick_retry_at.map_or(true, |t| at >= t);
                let fd = g.checkpoint_full_retry_at.map_or(true, |t| at >= t);
                (true, qd, fd)
            }
        };
        if !pending {
            return false;
        }
        if s.driver() != Driver::SQLite {
            let mut g = self.runtime_status.write().unwrap();
            g.driver = s.driver().as_str().to_string();
            g.checkpoint_pending = false;
            g.consecutive_checkpoint_failures = 0;
            g.checkpoint_quick_retry_at = None;
            g.checkpoint_full_retry_at = None;
            return true;
        }
        if !quick_due {
            return false;
        }
        let res = s.checkpoint_wal().await;
        let failed = res.is_err();
        self.record_checkpoint_result(
            s.driver().as_str(),
            res.as_ref().err().map(String::as_str),
            at,
        );
        if failed && full_due {
            let mut g = self.runtime_status.write().unwrap();
            if g.checkpoint_pending {
                g.checkpoint_full_retry_at =
                    Some(at + ChronoDuration::seconds(CHECKPOINT_FULL_RETRY_SECS));
            }
        }
        true
    }

    fn checkpoint_is_pending(&self) -> bool {
        self.runtime_status.read().unwrap().checkpoint_pending
    }

    fn begin_compact_step(
        &self,
        driver: &str,
        metric_name: &str,
        index: usize,
        total: usize,
        at: DateTime<Utc>,
    ) {
        let mut g = self.runtime_status.write().unwrap();
        if index == 0 || g.total != total || g.cycle_started_at.is_none() {
            g.cycle_started_at = Some(at);
            g.cycle_written = 0;
            g.cycle_error.clear();
        }
        g.driver = driver.to_string();
        g.compacting = true;
        g.current_metric = metric_name.to_string();
        g.progress = index + 1;
        g.total = total;
        g.last_step_at = Some(at);
        let remaining = total.saturating_sub(index) as i64;
        let mut next = at + ChronoDuration::seconds(remaining * COMPACT_STEP_INTERVAL.as_secs() as i64);
        if g.checkpoint_pending {
            if let Some(q) = g.checkpoint_quick_retry_at {
                if q < next {
                    next = q;
                }
            }
        }
        g.next_checkpoint_at = Some(next);
    }

    fn finish_compact_step(
        &self,
        written: usize,
        cycle_completed: bool,
        err: Option<&str>,
        at: DateTime<Utc>,
    ) {
        let mut g = self.runtime_status.write().unwrap();
        g.compacting = false;
        g.last_step_at = Some(at);
        g.cycle_written += written;
        if let Some(e) = err {
            g.cycle_error = e.to_string();
        }
        if !cycle_completed {
            let remaining = g.total.saturating_sub(g.progress) as i64;
            let mut next =
                at + ChronoDuration::seconds(remaining * COMPACT_STEP_INTERVAL.as_secs() as i64);
            if g.checkpoint_pending {
                if let Some(q) = g.checkpoint_quick_retry_at {
                    if q < next {
                        next = q;
                    }
                }
            }
            g.next_checkpoint_at = Some(next);
            return;
        }
        g.last_cycle_completed_at = Some(at);
        if g.checkpoint_pending {
            g.next_checkpoint_at = g.checkpoint_quick_retry_at;
        } else {
            g.next_checkpoint_at =
                Some(at + ChronoDuration::seconds(g.total as i64 * COMPACT_STEP_INTERVAL.as_secs() as i64));
        }
        if !g.cycle_error.is_empty() {
            g.consecutive_cycle_failures += 1;
            g.last_error = g.cycle_error.clone();
        } else {
            g.consecutive_cycle_failures = 0;
            if !g.checkpoint_pending {
                g.last_error.clear();
            }
        }
        g.cycle_error.clear();
    }

    fn finish_empty_compact_cycle(&self, driver: &str, err: Option<&str>, at: DateTime<Utc>) {
        let mut g = self.runtime_status.write().unwrap();
        g.driver = driver.to_string();
        g.compacting = false;
        g.current_metric.clear();
        g.progress = 0;
        g.total = 0;
        g.cycle_started_at = Some(at);
        g.last_step_at = Some(at);
        g.last_cycle_completed_at = Some(at);
        if g.checkpoint_pending {
            g.next_checkpoint_at = g.checkpoint_quick_retry_at;
        } else {
            g.next_checkpoint_at =
                Some(at + ChronoDuration::seconds(COMPACT_STEP_INTERVAL.as_secs() as i64));
        }
        if let Some(e) = err {
            g.consecutive_cycle_failures += 1;
            g.last_error = e.to_string();
        } else {
            g.consecutive_cycle_failures = 0;
            if !g.checkpoint_pending {
                g.last_error.clear();
            }
        }
    }

    fn clear_digest_handoff_deferred(&self, metric_name: &str) {
        let mut g = self.runtime_status.write().unwrap();
        g.digest_handoff_deferred.retain(|x| x.metric != metric_name);
    }

    fn record_checkpoint_result(&self, driver: &str, err: Option<&str>, at: DateTime<Utc>) {
        let mut g = self.runtime_status.write().unwrap();
        g.driver = driver.to_string();
        g.last_checkpoint_attempt_at = Some(at);
        if let Some(e) = err {
            g.checkpoint_pending = true;
            g.consecutive_checkpoint_failures += 1;
            g.last_error = e.to_string();
            let quick = at + ChronoDuration::seconds(CHECKPOINT_QUICK_RETRY_SECS);
            g.checkpoint_quick_retry_at = Some(quick);
            if g.checkpoint_full_retry_at.is_none() {
                g.checkpoint_full_retry_at =
                    Some(at + ChronoDuration::seconds(CHECKPOINT_FULL_RETRY_SECS));
            }
            g.next_checkpoint_at = Some(quick);
            return;
        }
        g.checkpoint_pending = false;
        g.consecutive_checkpoint_failures = 0;
        g.checkpoint_quick_retry_at = None;
        g.checkpoint_full_retry_at = None;
        g.last_checkpoint_success_at = Some(at);
        if g.consecutive_cycle_failures == 0 {
            g.last_error.clear();
        }
    }

    pub async fn inspect_storage(&self) -> Result<StorageInfo, String> {
        let _op_guard = self.store_ops.read().await;
        let s = self.require_store()?;
        let driver = s.driver();
        let action = s.maintenance_action();
        if driver == Driver::SQLite {
            let files = s.sqlite_files().await?;
            return Ok(StorageInfo {
                driver,
                action,
                size: files.total(),
                files: Some(files),
            });
        }
        let size = s.storage_size().await?;
        Ok(StorageInfo {
            driver,
            action,
            size,
            files: None,
        })
    }

    pub async fn reclaim_space(&self) -> Result<MaintenanceResult, String> {
        let _op_guard = self.store_ops.write().await;
        let s = self.require_store()?;
        let driver = s.driver();
        let action = s.maintenance_action();
        let (before, before_err) = match s.storage_size().await {
            Ok(v) => (v, None),
            Err(e) => (0, Some(e)),
        };
        let maint_res = s.reclaim_space().await;
        let (after, after_err) = match s.storage_size().await {
            Ok(v) => (v, None),
            Err(e) => (0, Some(e)),
        };
        let result = MaintenanceResult {
            driver,
            action,
            before,
            after,
            before_size_error: before_err,
            after_size_error: after_err,
        };
        if let Err(e) = maint_res {
            return Err(e);
        }
        Ok(result)
    }

    pub async fn backup_sqlite(&self, destination: &Path) -> Result<(), String> {
        let _op_guard = self.store_ops.read().await;
        let s = self.require_store()?;
        if s.driver() != Driver::SQLite {
            return Err(
                "complete historical backup is only available for the SQLite metric store"
                    .to_string(),
            );
        }
        s.backup_sqlite(destination).await
    }

    // ---- Store-to-Store Migration ----

    pub fn is_store_migration_running(&self) -> bool {
        self.migration.lock().unwrap().cancel_tx.is_some()
    }

    pub fn get_store_migration_progress(&self) -> StoreMigrationProgress {
        self.migration.lock().unwrap().progress.clone()
    }

    pub fn resolve_store_migration_source_fingerprint(&self, driver: &str, dsn: &str) -> String {
        let dsn = dsn.trim();
        if !dsn.is_empty() {
            let d = resolve_driver_from_config(driver, dsn);
            return format!("{}|{}", d.as_str(), dsn);
        }
        let saved = self
            .config
            .get_string_no_write(MIGRATION_TARGET_KEY, "");
        if !saved.is_empty() {
            return saved;
        }
        default_sqlite_fingerprint()
    }

    pub async fn run_startup_migration(&self) -> Result<(), String> {
        let s = self.require_store()?;
        let cfg = self.load_config();
        let current = target_fingerprint(&cfg);
        let saved = self
            .config
            .get_string_no_write(MIGRATION_TARGET_KEY, "");
        if saved == current {
            return Ok(());
        }
        let prev = if saved.is_empty() {
            default_sqlite_fingerprint()
        } else {
            saved
        };
        if prev != current {
            let prev_cfg = config_from_fingerprint(&prev, &cfg)?;
            let src_metric_cfg = self.build_metric_config(&prev_cfg, true)?;
            let src = MetricStore::open(src_metric_cfg)
                .await
                .map_err(|e| format!("open previous metrics store ({prev}): {e}"))?;
            let (_, cancel_rx) = watch::channel(false);
            let res = migrate_between_stores(&src, &s, &cancel_rx, None).await;
            let _ = src.close().await;
            let total = res.map_err(|e| format!("store-to-store metrics migration failed: {e}"))?;
            log::info(
                "metricstore",
                &format!("Store-to-store metrics migration completed ({total} points)"),
            );
        }
        let _ = self.config.set(MIGRATION_TARGET_KEY, &current);
        Ok(())
    }

    pub async fn start_store_migration(
        self: &Arc<Self>,
        source_driver: &str,
        source_dsn: &str,
    ) -> Result<(), String> {
        let cfg = self.load_config();
        let target_fp = target_fingerprint(&cfg);
        let source_fp = self.resolve_store_migration_source_fingerprint(source_driver, source_dsn);
        if source_fp == target_fp {
            return Err(
                "source and target metrics database are the same; nothing to migrate".to_string(),
            );
        }
        let src_cfg = config_from_fingerprint(&source_fp, &cfg)?;
        let Ok(op_guard) = self.store_ops.clone().try_write_owned() else {
            return Err(ERR_STORE_BUSY.to_string());
        };
        let dst = self.require_store()?;
        let active_fp = self.fingerprint.read().unwrap().clone();
        if active_fp != target_fp {
            return Err("active metric store does not match the configured migration target; wait for hot reload and retry".to_string());
        }

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let (done_tx, done_rx) = watch::channel(false);
        {
            let mut m = self.migration.lock().unwrap();
            if m.closing {
                return Err(ERR_STORE_BUSY.to_string());
            }
            if m.cancel_tx.is_some() {
                return Err("a store migration is already in progress".to_string());
            }
            m.cancel_tx = Some(cancel_tx);
            m.done_rx = Some(done_rx);
            m.progress = StoreMigrationProgress {
                status: "running".to_string(),
                source_driver: resolve_driver_from_config(&src_cfg.driver, &src_cfg.dsn)
                    .as_str()
                    .to_string(),
                source_dsn: mask_dsn(&src_cfg.dsn),
                target_driver: resolve_driver_from_config(&cfg.driver, &cfg.dsn)
                    .as_str()
                    .to_string(),
                target_dsn: mask_dsn(&cfg.dsn),
                total_metrics: 0,
                current_metric: String::new(),
                metrics_done: 0,
                migrated_points: 0,
                start_time: Some(Utc::now()),
                end_time: None,
                error: String::new(),
            };
        }

        let svc = Arc::clone(self);
        tokio::spawn(async move {
            let _owned_lease = op_guard;
            let src_res = match svc.build_metric_config(&src_cfg, true) {
                Ok(mc) => MetricStore::open(mc).await,
                Err(e) => Err(e),
            };
            let src = match src_res {
                Ok(s) => s,
                Err(e) => {
                    svc.finish_store_migration("failed", Some(format!("open source metrics store: {e}")));
                    svc.clear_migration_handles(&done_tx);
                    return;
                }
            };

            let svc_obs = Arc::clone(&svc);
            let observe = Box::new(
                move |current_metric: &str, idx: usize, total: usize, added: i64| {
                    let mut m = svc_obs.migration.lock().unwrap();
                    m.progress.current_metric = current_metric.to_string();
                    m.progress.metrics_done = idx;
                    m.progress.total_metrics = total;
                    m.progress.migrated_points += added;
                },
            );

            let res = migrate_between_stores(&src, &dst, &cancel_rx, Some(observe)).await;
            let _ = src.close().await;
            match res {
                Ok(total) => {
                    let _ = svc.config.set(MIGRATION_TARGET_KEY, &target_fp);
                    svc.finish_store_migration("completed", None);
                    log::info(
                        "metricstore",
                        &format!("[store-migration] completed via API ({total} points)"),
                    );
                }
                Err(e) => {
                    if *cancel_rx.borrow() {
                        svc.finish_store_migration("canceled", None);
                    } else {
                        svc.finish_store_migration("failed", Some(e));
                    }
                }
            }
            svc.clear_migration_handles(&done_tx);
        });
        Ok(())
    }

    pub async fn cancel_store_migration(&self) -> Result<(), String> {
        let (cancel_tx, done_rx) = {
            let m = self.migration.lock().unwrap();
            (m.cancel_tx.clone(), m.done_rx.clone())
        };
        let Some(tx) = cancel_tx else {
            return Err("no store migration is currently running".to_string());
        };
        let _ = tx.send(true);
        if let Some(mut rx) = done_rx {
            let _ = tokio::time::timeout(Duration::from_secs(30), rx.wait_for(|&done| done))
                .await
                .map_err(|_| "wait for store migration to cancel: timed out".to_string())?;
        }
        Ok(())
    }

    async fn stop_store_migration_for_close(&self) -> Result<(), String> {
        let (cancel_tx, done_rx) = {
            let mut m = self.migration.lock().unwrap();
            m.closing = true;
            (m.cancel_tx.clone(), m.done_rx.clone())
        };
        if let Some(tx) = cancel_tx {
            let _ = tx.send(true);
            if let Some(mut rx) = done_rx {
                let _ = tokio::time::timeout(Duration::from_secs(30), rx.wait_for(|&done| done))
                    .await
                    .map_err(|_| "wait for store migration to cancel: timed out".to_string())?;
            }
        }
        Ok(())
    }

    fn finish_store_migration(&self, status: &str, err: Option<String>) {
        let mut m = self.migration.lock().unwrap();
        m.progress.status = status.to_string();
        m.progress.end_time = Some(Utc::now());
        if let Some(e) = err {
            m.progress.error = e;
        }
        if status == "completed" && m.progress.total_metrics > 0 {
            m.progress.metrics_done = m.progress.total_metrics;
        }
    }

    fn clear_migration_handles(&self, done_tx: &watch::Sender<bool>) {
        let mut m = self.migration.lock().unwrap();
        m.cancel_tx = None;
        m.done_rx = None;
        let _ = done_tx.send(true);
    }
}

// ---- Batcher helpers ----

fn drain_reports(
    rx: &mut mpsc::Receiver<v2::Report>,
    handle: &BatcherHandle,
    pending: &mut Vec<v2::Report>,
) {
    while pending.len() < REPORT_BATCH_QUEUE_SIZE {
        match rx.try_recv() {
            Ok(r) => {
                handle.queued_reports.fetch_sub(1, Ordering::Relaxed);
                pending.push(r);
            }
            Err(_) => break,
        }
    }
}

async fn write_pending_reports(
    svc: &MetricStoreService,
    pending: &mut Vec<v2::Report>,
) -> Result<(), String> {
    if pending.is_empty() {
        return Ok(());
    }
    let batch = std::mem::take(pending);
    if let Err(e) = svc.write_report_batch(&batch).await {
        *pending = batch;
        return Err(e);
    }
    Ok(())
}

async fn drain_pings_and_write(
    svc: &MetricStoreService,
    rx: &mut mpsc::Receiver<PingBatchItem>,
    first: Option<PingBatchItem>,
) {
    const MAX_PING_COALESCE: usize = 512;
    let mut batch: Vec<PingBatchItem> = Vec::new();
    if let Some(item) = first {
        batch.push(item);
    }
    while batch.len() < MAX_PING_COALESCE {
        match rx.try_recv() {
            Ok(item) => batch.push(item),
            Err(_) => break,
        }
    }
    if batch.is_empty() {
        return;
    }
    let mut writable = Vec::with_capacity(batch.len());
    for item in batch {
        let assignment = PingAssignment {
            client: item.rec.client.clone(),
            task_id: item.rec.task_id,
        };
        if svc.entity_writes_blocked(&item.rec.client)
            || svc.ping_task_writes_blocked(item.rec.task_id)
            || svc.ping_assignment_writes_blocked(&assignment)
        {
            let _ = item.done.send(Err(ERR_METRIC_WRITE_BLOCKED.to_string()));
        } else {
            writable.push(item);
        }
    }
    if writable.is_empty() {
        return;
    }
    let recs: Vec<PingRecord> = writable.iter().map(|i| i.rec.clone()).collect();
    let res = svc.write_ping_records(&recs).await;
    for item in writable {
        let _ = item.done.send(res.clone());
    }
}

// ---- Metric Definitions & Conversion ----

pub async fn ensure_builtin_metric_definitions(
    store: &MetricStore,
    default_retention_days: i32,
) -> Result<(), String> {
    let default_days = default_retention_days.max(DEFAULT_BUILTIN_METRIC_RETENTION_DAYS);
    let defs: &[(&str, MetricType, &str, &str)] = &[
        (METRIC_CPU, MetricType::Gauge, "%", "CPU usage percentage"),
        (METRIC_GPU, MetricType::Gauge, "%", "GPU usage percentage"),
        (METRIC_GPU_DEVICE_USAGE, MetricType::Gauge, "%", "Per-device GPU utilization"),
        (METRIC_GPU_MEM, MetricType::Gauge, "bytes", "GPU memory used"),
        (METRIC_GPU_MEM_TOTAL, MetricType::Gauge, "bytes", "GPU memory total"),
        (METRIC_GPU_TEMP, MetricType::Gauge, "°C", "GPU temperature"),
        (METRIC_RAM, MetricType::Gauge, "bytes", "RAM used"),
        (METRIC_SWAP, MetricType::Gauge, "bytes", "Swap used"),
        (METRIC_LOAD, MetricType::Gauge, "", "System load average"),
        (METRIC_DISK, MetricType::Gauge, "bytes", "Disk used"),
        (METRIC_NET_IN, MetricType::Gauge, "bytes/s", "Network in rate"),
        (METRIC_NET_OUT, MetricType::Gauge, "bytes/s", "Network out rate"),
        (METRIC_NET_TOTAL_UP, MetricType::Counter, "bytes", "Network total upload"),
        (METRIC_NET_TOTAL_DOWN, MetricType::Counter, "bytes", "Network total download"),
        (METRIC_TRAFFIC_UP, MetricType::Gauge, "bytes", "Traffic upload delta"),
        (METRIC_TRAFFIC_DOWN, MetricType::Gauge, "bytes", "Traffic download delta"),
        (METRIC_PROCESS, MetricType::Gauge, "count", "Process count"),
        (METRIC_CONNECTIONS, MetricType::Gauge, "count", "TCP connections"),
        (METRIC_CONNECTIONS_UDP, MetricType::Gauge, "count", "UDP connections"),
        (METRIC_PING_LATENCY, MetricType::Gauge, "ms", "Ping latency"),
        (METRIC_PING_LOSS, MetricType::Gauge, "ratio", "Ping packet loss indicator"),
    ];

    for &(name, ref mtype, unit, desc) in defs {
        let existing = store.get_metric(name).await?;
        let retention_days = match existing {
            Some(ex) if ex.retention_days == 0 => {
                store.set_metric_retention(name, 0).await?;
                continue;
            }
            Some(ex) => ex.retention_days,
            None => default_days,
        };
        store
            .upsert_metric(Definition {
                name: name.to_string(),
                r#type: mtype.clone(),
                unit: unit.to_string(),
                description: desc.to_string(),
                retention_days,
                metadata: BTreeMap::new(),
                created_at: Utc::now(),
                updated_at: Utc::now(),
            })
            .await?;
    }
    Ok(())
}

pub fn default_rollup_policy() -> RollupPolicy {
    RollupPolicy {
        raw_retention: DEFAULT_ROLLUP_RAW_RETENTION,
        tiers: vec![
            RollupTier {
                interval: DEFAULT_ROLLUP_FINEST_TIER,
                retention: Duration::from_secs(48 * 3600),
            },
            RollupTier {
                interval: Duration::from_secs(5 * 60),
                retention: Duration::from_secs(14 * 86400),
            },
            RollupTier {
                interval: Duration::from_secs(3600),
                retention: Duration::from_secs(14 * 86400),
            },
        ],
        compression: 100.0,
    }
}

pub fn resolve_driver_from_config(configured_driver: &str, dsn: &str) -> Driver {
    if let Some(d) = infer_driver_from_dsn(dsn) {
        return d;
    }
    match configured_driver.trim().to_ascii_lowercase().as_str() {
        "mysql" => Driver::MySQL,
        "postgresql" | "postgres" => Driver::PostgreSQL,
        _ => Driver::SQLite,
    }
}

pub fn infer_driver_from_dsn(dsn: &str) -> Option<Driver> {
    let raw = dsn.trim();
    if raw.is_empty() {
        return Some(Driver::SQLite);
    }
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("postgres://") || lower.starts_with("postgresql://") {
        return Some(Driver::PostgreSQL);
    }
    if raw == ":memory:"
        || lower.starts_with("file:")
        || lower.starts_with("sqlite://")
        || lower.starts_with("sqlite3://")
    {
        return Some(Driver::SQLite);
    }
    if lower.starts_with("mysql://") {
        return Some(Driver::MySQL);
    }
    if looks_like_pg_kv_dsn(&lower) {
        return Some(Driver::PostgreSQL);
    }
    if looks_like_mysql_dsn(&lower) {
        return Some(Driver::MySQL);
    }
    if looks_like_sqlite_path(&lower) {
        return Some(Driver::SQLite);
    }
    None
}

fn looks_like_pg_kv_dsn(lower: &str) -> bool {
    if !lower.contains('=') || lower.contains("://") {
        return false;
    }
    let keys = ["host=", "user=", "password=", "dbname=", "port=", "sslmode="];
    let matched = keys.iter().filter(|k| lower.contains(*k)).count();
    lower.contains("dbname=") || matched >= 2
}

fn looks_like_mysql_dsn(lower: &str) -> bool {
    if lower.contains("://") || lower.contains(' ') {
        return false;
    }
    if lower.contains("@tcp(") || lower.contains("@unix(") || lower.contains("@/") {
        return true;
    }
    lower.contains('@') && lower.contains('/')
}

fn looks_like_sqlite_path(lower: &str) -> bool {
    let path = lower.split('?').next().unwrap_or(lower);
    path.ends_with(".db") || path.ends_with(".sqlite") || path.ends_with(".sqlite3")
}

pub fn strip_shared_cache(dsn: &str) -> String {
    if !dsn.contains("cache=shared") {
        return dsn.to_string();
    }
    let Some((base, query)) = dsn.split_once('?') else {
        return dsn.to_string();
    };
    let kept: Vec<&str> = query.split('&').filter(|p| *p != "cache=shared").collect();
    if kept.is_empty() {
        base.to_string()
    } else {
        format!("{base}?{}", kept.join("&"))
    }
}

pub fn target_fingerprint(cfg: &MetricStoreConfig) -> String {
    let driver = resolve_driver_from_config(&cfg.driver, &cfg.dsn);
    format!("{}|{}", driver.as_str(), cfg.dsn.trim())
}

fn default_sqlite_fingerprint() -> String {
    target_fingerprint(&MetricStoreConfig::default())
}

fn config_from_fingerprint(
    fp: &str,
    base: &MetricStoreConfig,
) -> Result<MetricStoreConfig, String> {
    let Some((driver, dsn)) = fp.split_once('|') else {
        return Err(format!("invalid target fingerprint: {fp:?}"));
    };
    if driver.trim().is_empty() {
        return Err(format!("empty driver in target fingerprint: {fp:?}"));
    }
    Ok(MetricStoreConfig {
        driver: driver.to_string(),
        dsn: dsn.to_string(),
        table_prefix: base.table_prefix.clone(),
        max_open_conns: base.max_open_conns,
        max_idle_conns: base.max_idle_conns,
    })
}

pub fn mask_dsn(dsn: &str) -> String {
    let dsn = dsn.trim();
    if dsn.is_empty() {
        return String::new();
    }
    if dsn.contains("password=") {
        return dsn
            .split_whitespace()
            .map(|part| {
                if part.to_ascii_lowercase().starts_with("password=") {
                    "password=***"
                } else {
                    part
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
    }
    if let Some(at) = dsn.rfind('@') {
        if at > 0 {
            let head = &dsn[..at];
            let tail = &dsn[at..];
            if let Some(colon) = head.rfind(':') {
                return format!("{}:*{}{}", &head[..colon], "**", tail);
            }
        }
    }
    dsn.to_string()
}

pub fn traffic_counter_delta(current: i64, previous: i64) -> i64 {
    if current < 0 || previous < 0 {
        return 0;
    }
    if current >= previous {
        current - previous
    } else {
        0
    }
}

pub fn report_traffic_counter_delta(
    current: i64,
    previous: i64,
    bytes_per_second: i64,
    elapsed: ChronoDuration,
) -> i64 {
    let delta = traffic_counter_delta(current, previous);
    if delta == 0 || elapsed <= ChronoDuration::zero() {
        return delta;
    }
    if delta > report_traffic_delta_upper_bound(bytes_per_second, elapsed) {
        return 0;
    }
    delta
}

fn report_traffic_delta_upper_bound(bytes_per_second: i64, elapsed: ChronoDuration) -> i64 {
    if bytes_per_second <= 0 {
        return REPORT_TRAFFIC_RATE_ALLOWANCE;
    }
    let nanos = elapsed.num_nanoseconds().unwrap_or(i64::MAX);
    if nanos <= 0 {
        return REPORT_TRAFFIC_RATE_ALLOWANCE;
    }
    let seconds = (nanos.saturating_add(999_999_999)) / 1_000_000_000;
    if seconds <= 0 {
        return REPORT_TRAFFIC_RATE_ALLOWANCE;
    }
    let expected = bytes_per_second.saturating_mul(seconds);
    expected
        .saturating_mul(REPORT_TRAFFIC_RATE_MULTIPLIER)
        .saturating_add(REPORT_TRAFFIC_RATE_ALLOWANCE)
}

pub fn round_latency_ms(value: f64) -> f64 {
    if !value.is_finite() {
        return value;
    }
    (value * 100.0).round() / 100.0
}

fn report_metric_points(report: &v2::Report, traffic_up: i64, traffic_down: i64) -> Vec<Point> {
    let id = &report.uuid;
    let ts = report.updated_at;
    let mut points = vec![
        Point::new(METRIC_CPU, id, ts, report.cpu.usage),
        Point::new(METRIC_RAM, id, ts, report.ram.used as f64),
        Point::new(METRIC_SWAP, id, ts, report.swap.used as f64),
        Point::new(METRIC_LOAD, id, ts, report.load.load1),
        Point::new(METRIC_DISK, id, ts, report.disk.used as f64),
        Point::new(METRIC_NET_IN, id, ts, report.network.down as f64),
        Point::new(METRIC_NET_OUT, id, ts, report.network.up as f64),
        Point::new(METRIC_NET_TOTAL_UP, id, ts, report.network.total_up as f64),
        Point::new(METRIC_NET_TOTAL_DOWN, id, ts, report.network.total_down as f64),
        Point::new(METRIC_TRAFFIC_UP, id, ts, traffic_up as f64),
        Point::new(METRIC_TRAFFIC_DOWN, id, ts, traffic_down as f64),
        Point::new(METRIC_PROCESS, id, ts, report.process as f64),
        Point::new(METRIC_CONNECTIONS, id, ts, report.connections.tcp as f64),
        Point::new(METRIC_CONNECTIONS_UDP, id, ts, report.connections.udp as f64),
    ];
    if let Some(ref gpu) = report.gpu {
        points.push(Point::new(METRIC_GPU, id, ts, gpu.average_usage));
        for (idx, dev) in gpu.detailed_info.iter().enumerate() {
            let mut tags = BTreeMap::new();
            tags.insert("device_index".to_string(), idx.to_string());
            tags.insert("device_name".to_string(), dev.name.clone());
            points.push(Point::new(METRIC_GPU_MEM, id, ts, dev.memory_used as f64).with_tags(tags.clone()));
            points.push(Point::new(METRIC_GPU_MEM_TOTAL, id, ts, dev.memory_total as f64).with_tags(tags.clone()));
            points.push(Point::new(METRIC_GPU_DEVICE_USAGE, id, ts, dev.utilization).with_tags(tags.clone()));
            points.push(Point::new(METRIC_GPU_TEMP, id, ts, dev.temperature as f64).with_tags(tags));
        }
    }
    points
}

fn ping_metric_points(rec: &PingRecord, include_loss: bool) -> Vec<Point> {
    let val = if rec.value >= 0.0 {
        round_latency_ms(rec.value)
    } else {
        rec.value
    };
    let mut tags = BTreeMap::new();
    tags.insert("task_id".to_string(), rec.task_id.to_string());
    let mut points = vec![Point::new(METRIC_PING_LATENCY, &rec.client, rec.time, val).with_tags(tags.clone())];
    if include_loss {
        let loss = if val < 0.0 { 1.0 } else { 0.0 };
        points.push(Point::new(METRIC_PING_LOSS, &rec.client, rec.time, loss).with_tags(tags));
    }
    points
}

async fn latest_report_counter(
    s: &MetricStore,
    metric_name: &str,
    entity_id: &str,
    before: DateTime<Utc>,
) -> Result<Option<(i64, DateTime<Utc>)>, String> {
    let pt = s.latest_before(metric_name, entity_id, before).await?;
    Ok(pt.map(|p| (p.value as i64, p.timestamp.with_timezone(&Utc))))
}

async fn delete_ping_assignment_records(
    s: &MetricStore,
    client: &str,
    task_tag: &str,
) -> Result<(), String> {
    let mut tags = BTreeMap::new();
    tags.insert("task_id".to_string(), task_tag.to_string());
    for &metric_name in PING_METRIC_NAMES {
        s.delete_series(&Query {
            metric_name: metric_name.to_string(),
            entity_id: client.to_string(),
            tags: tags.clone(),
            ..Default::default()
        })
        .await?;
    }
    Ok(())
}

fn record_metric_names_for_load_type(load_type: &str) -> &'static [&'static str] {
    match load_type.trim().to_ascii_lowercase().as_str() {
        "cpu" => &[METRIC_CPU],
        "gpu" => &[METRIC_GPU],
        "ram" => &[METRIC_RAM],
        "swap" => &[METRIC_SWAP],
        "load" => &[METRIC_LOAD],
        "temp" => &[METRIC_CPU],
        "disk" => &[METRIC_DISK],
        "net_in" | "netin" => &[METRIC_NET_IN],
        "net_out" | "netout" => &[METRIC_NET_OUT],
        "network" => &[
            METRIC_NET_IN,
            METRIC_NET_OUT,
            METRIC_NET_TOTAL_UP,
            METRIC_NET_TOTAL_DOWN,
        ],
        "process" => &[METRIC_PROCESS],
        "connections" => &[METRIC_CONNECTIONS, METRIC_CONNECTIONS_UDP],
        _ => LOAD_RECORD_METRIC_NAMES,
    }
}

fn record_metric_aggregation(metric_name: &str) -> Aggregation {
    match metric_name {
        METRIC_TRAFFIC_UP | METRIC_TRAFFIC_DOWN => Aggregation::Sum,
        METRIC_NET_TOTAL_UP | METRIC_NET_TOTAL_DOWN => Aggregation::Last,
        _ => Aggregation::Avg,
    }
}

fn record_series_interval(
    s: &MetricStore,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    now: DateTime<Utc>,
    max_points: usize,
) -> Duration {
    let interval = record_downsample_interval(end - start, max_points);
    s.compatible_series_interval(start, now, interval)
}

fn record_downsample_interval(range: ChronoDuration, max_points: usize) -> Duration {
    let max_pts = if max_points == 0 { 500 } else { max_points } as i128;
    let nanos = range.num_nanoseconds().unwrap_or(0) as i128;
    if nanos <= 0 {
        return Duration::from_secs(1);
    }
    let interval_ns = ((nanos + max_pts - 1) / max_pts).max(1_000_000_000) as u64;
    floor_standard_interval(Duration::from_nanos(interval_ns))
}

fn ping_query_interval(range: ChronoDuration, max_points: usize) -> Duration {
    let max_pts = if max_points == 0 { 4000 } else { max_points } as i128;
    let nanos = range.num_nanoseconds().unwrap_or(0) as i128;
    if nanos <= 0 {
        return Duration::from_secs(1);
    }
    let interval_ns = ((nanos + max_pts - 1) / max_pts).max(1_000_000_000) as u64;
    floor_standard_interval(Duration::from_nanos(interval_ns))
}

fn record_client_max_points(max_points: usize) -> usize {
    if max_points == 0 || max_points > 500 {
        500
    } else {
        max_points
    }
}

fn record_per_entity_max_points(max_points: usize, entity_count: usize) -> usize {
    if max_points == 0 || entity_count == 0 {
        return 500;
    }
    let quotient = max_points / entity_count;
    if quotient >= 250 {
        return 500;
    }
    let mut points = quotient * 2;
    let remainder = max_points % entity_count;
    if remainder > 0 {
        points += 1;
        if remainder > entity_count - remainder {
            points += 1;
        }
    }
    points.clamp(16, 500)
}

async fn list_record_entity_ids(
    s: &MetricStore,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    interval: Duration,
    metric_names: &[&str],
) -> Result<Vec<String>, String> {
    let mut seen = HashSet::new();
    let padded_start =
        start - ChronoDuration::from_std(interval).unwrap_or_else(|_| ChronoDuration::seconds(60));
    for &metric_name in metric_names {
        let ids = s
            .entity_ids(&Query {
                metric_name: metric_name.to_string(),
                start: padded_start,
                end,
                ..Default::default()
            })
            .await?;
        for id in ids {
            seen.insert(id);
        }
    }
    let mut out: Vec<String> = seen.into_iter().collect();
    out.sort();
    Ok(out)
}

async fn get_records_by_client_and_time_from_series(
    s: &MetricStore,
    client_uuid: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    metric_names: &[&str],
    max_points: usize,
) -> Result<Vec<Record>, String> {
    let now = Utc::now();
    let interval = record_series_interval(s, start, end, now, max_points);
    let queries: Vec<AggregateQuery> = metric_names
        .iter()
        .map(|&name| AggregateQuery {
            query: Query {
                metric_name: name.to_string(),
                entity_id: client_uuid.to_string(),
                start,
                end,
                tags: BTreeMap::new(),
                order: Order::Asc,
                limit: 0,
                offset: 0,
            },
            aggregation: record_metric_aggregation(name),
            interval,
            preserve_series: false,
            omit_tags: true,
            bucket_limit: 0,
            bucket_offset: 0,
        })
        .collect();
    let series = s.series_batch(&queries, now).await?;
    let mut record_map: HashMap<(String, i64), Record> = HashMap::new();
    for (idx, points) in series.into_iter().enumerate() {
        let metric_name = metric_names[idx];
        for p in points {
            let entity_id = if p.entity_id.is_empty() {
                client_uuid.to_string()
            } else {
                p.entity_id
            };
            let key = (entity_id.clone(), p.bucket.timestamp());
            let rec = record_map.entry(key).or_insert_with(|| Record {
                client: entity_id,
                time: p.bucket.with_timezone(&Utc),
                ..Default::default()
            });
            apply_record_metric_value(rec, metric_name, p.value);
        }
    }
    let mut records: Vec<Record> = record_map.into_values().collect();
    sort_records(&mut records);
    Ok(records)
}

fn apply_record_metric_value(rec: &mut Record, metric_name: &str, value: f64) {
    match metric_name {
        METRIC_CPU => rec.cpu = value as f32,
        METRIC_GPU => rec.gpu = value as f32,
        METRIC_RAM => rec.ram = value as i64,
        METRIC_SWAP => rec.swap = value as i64,
        METRIC_LOAD => rec.load = value as f32,
        METRIC_DISK => rec.disk = value as i64,
        METRIC_NET_IN => rec.net_in = value as i64,
        METRIC_NET_OUT => rec.net_out = value as i64,
        METRIC_NET_TOTAL_UP => rec.net_total_up = value as i64,
        METRIC_NET_TOTAL_DOWN => rec.net_total_down = value as i64,
        METRIC_TRAFFIC_UP => {
            rec.traffic_up = value as i64;
            rec.traffic_up_set = true;
        }
        METRIC_TRAFFIC_DOWN => {
            rec.traffic_down = value as i64;
            rec.traffic_down_set = true;
        }
        METRIC_PROCESS => rec.process = value as i32,
        METRIC_CONNECTIONS => rec.connections = value as i32,
        METRIC_CONNECTIONS_UDP => rec.connections_udp = value as i32,
        _ => {}
    }
}

fn apply_dashboard_traffic_metric_value(
    rec: &mut DashboardTrafficRecord,
    metric_name: &str,
    value: f64,
) {
    match metric_name {
        METRIC_NET_TOTAL_UP => rec.net_total_up = value as i64,
        METRIC_NET_TOTAL_DOWN => rec.net_total_down = value as i64,
        METRIC_TRAFFIC_UP => {
            rec.traffic_up = value as i64;
            rec.traffic_up_set = true;
        }
        METRIC_TRAFFIC_DOWN => {
            rec.traffic_down = value as i64;
            rec.traffic_down_set = true;
        }
        _ => {}
    }
}

fn sort_records(records: &mut [Record]) {
    records.sort_by(|a, b| a.client.cmp(&b.client).then_with(|| a.time.cmp(&b.time)));
}

pub fn ping_loss_stats_from_points(points: &[AggregatePoint]) -> PingLossStats {
    let mut stats = PingLossStats::default();
    for p in points {
        if p.count == 0 {
            continue;
        }
        let count = p.count as i64;
        let lost = (p.value * p.count as f64).round().clamp(0.0, count as f64) as i64;
        stats.total += count;
        stats.lost += lost;
    }
    stats
}

fn loss_ratio_by_bucket(points: &[AggregatePoint]) -> HashMap<i64, f64> {
    let mut out = HashMap::with_capacity(points.len());
    for p in points {
        if p.count == 0 || p.value.is_nan() {
            continue;
        }
        if let Some(ns) = p.bucket.with_timezone(&Utc).timestamp_nanos_opt() {
            out.insert(ns, p.value.clamp(0.0, 1.0));
        }
    }
    out
}

fn bucket_success_count(p: &AggregatePoint, loss_ratio: &HashMap<i64, f64>) -> i64 {
    if p.count == 0 || p.value < 0.0 || p.value.is_nan() {
        return 0;
    }
    let total = p.count as i64;
    let Some(ns) = p.bucket.with_timezone(&Utc).timestamp_nanos_opt() else {
        return total;
    };
    let Some(&ratio) = loss_ratio.get(&ns) else {
        return total;
    };
    let lost = ((total as f64) * ratio).round().clamp(0.0, total as f64) as i64;
    total - lost
}

fn success_weighted_average(
    avg_points: &[AggregatePoint],
    loss_points: &[AggregatePoint],
) -> Option<f64> {
    let lr = loss_ratio_by_bucket(loss_points);
    let mut sum = 0.0;
    let mut success = 0i64;
    for p in avg_points {
        let c = bucket_success_count(p, &lr);
        if c <= 0 {
            continue;
        }
        sum += p.value * c as f64;
        success += c;
    }
    if success > 0 {
        Some(sum / success as f64)
    } else {
        None
    }
}

fn positive_extreme(points: &[AggregatePoint], want_min: bool) -> Option<f64> {
    let mut best: Option<f64> = None;
    for p in points {
        if p.count == 0 || p.value < 0.0 || p.value.is_nan() {
            continue;
        }
        best = Some(match best {
            None => p.value,
            Some(cur) => {
                if want_min {
                    cur.min(p.value)
                } else {
                    cur.max(p.value)
                }
            }
        });
    }
    best
}

fn combine_ping_health_stats(
    loss: PingLossStats,
    avg_points: &[AggregatePoint],
    min_points: &[AggregatePoint],
    max_points: &[AggregatePoint],
    loss_points: &[AggregatePoint],
) -> PingHealthStats {
    let mut stats = PingHealthStats {
        total: loss.total,
        lost: loss.lost,
        successful: (loss.total - loss.lost).max(0),
        ..Default::default()
    };
    if stats.successful > 0 {
        if let Some(avg) = success_weighted_average(avg_points, loss_points) {
            stats.average_latency_ms = round_latency_ms(avg);
            stats.has_latency = true;
        }
        let lr = loss_ratio_by_bucket(loss_points);
        let smin: Vec<AggregatePoint> = min_points
            .iter()
            .filter(|p| bucket_success_count(p, &lr) > 0)
            .cloned()
            .collect();
        let smax: Vec<AggregatePoint> = max_points
            .iter()
            .filter(|p| bucket_success_count(p, &lr) > 0)
            .cloned()
            .collect();
        if let Some(v) = positive_extreme(&smin, true) {
            stats.min_latency_ms = round_latency_ms(v);
            stats.has_latency = true;
        }
        if let Some(v) = positive_extreme(&smax, false) {
            stats.max_latency_ms = round_latency_ms(v);
            stats.has_latency = true;
        }
    }
    let from = ping_health_stats_from_latency_points(avg_points);
    stats.first_successful_at = from.first_successful_at;
    stats.last_successful_at = from.last_successful_at;
    stats
}

fn ping_health_stats_from_latency_points(points: &[AggregatePoint]) -> PingHealthStats {
    let mut stats = PingHealthStats::default();
    let mut weighted_sum = 0.0;
    for p in points {
        if p.count == 0 {
            continue;
        }
        let c = p.count as i64;
        stats.total += c;
        if p.value < 0.0 {
            stats.lost += c;
            continue;
        }
        stats.successful += c;
        weighted_sum += p.value * c as f64;
        if !stats.has_latency || p.value < stats.min_latency_ms {
            stats.min_latency_ms = p.value;
        }
        if !stats.has_latency || p.value > stats.max_latency_ms {
            stats.max_latency_ms = p.value;
        }
        let ts = p.bucket.with_timezone(&Utc);
        if stats.first_successful_at.map_or(true, |cur| ts < cur) {
            stats.first_successful_at = Some(ts);
        }
        if stats.last_successful_at.map_or(true, |cur| ts > cur) {
            stats.last_successful_at = Some(ts);
        }
        stats.has_latency = true;
    }
    if stats.successful > 0 {
        stats.average_latency_ms = round_latency_ms(weighted_sum / stats.successful as f64);
        stats.min_latency_ms = round_latency_ms(stats.min_latency_ms);
        stats.max_latency_ms = round_latency_ms(stats.max_latency_ms);
    }
    stats
}

fn ping_baseline_candidate_from_points(
    loss: PingLossStats,
    points: &[AggregatePoint],
) -> PingBaselineCandidate {
    let mut cand = PingBaselineCandidate {
        successful: (loss.total - loss.lost).max(0),
        median_ms: 0.0,
    };
    let mut vals: Vec<f64> = points
        .iter()
        .filter(|p| p.count > 0 && p.value >= 0.0 && !p.value.is_nan())
        .map(|p| p.value)
        .collect();
    if !vals.is_empty() {
        vals.sort_by(f64::total_cmp);
        let mid = vals.len() / 2;
        let med = if vals.len() % 2 == 1 {
            vals[mid]
        } else {
            (vals[mid - 1] + vals[mid]) / 2.0
        };
        if med > 0.0 {
            cand.median_ms = round_latency_ms(med);
        }
    }
    if cand.successful == 0 {
        cand.successful = ping_health_stats_from_latency_points(points).successful;
    }
    cand
}

async fn migrate_between_stores(
    src: &MetricStore,
    dst: &MetricStore,
    cancel_rx: &watch::Receiver<bool>,
    mut observe: Option<Box<dyn FnMut(&str, usize, usize, i64) + Send>>,
) -> Result<i64, String> {
    let defs = src.list_metrics().await?;
    let total_defs = defs.len();
    let mut total_points: i64 = 0;

    for (i, def) in defs.into_iter().enumerate() {
        if *cancel_rx.borrow() {
            return Err("migration canceled".to_string());
        }
        if let Some(ref mut cb) = observe {
            cb(&def.name, i, total_defs, 0);
        }
        dst.upsert_metric(def.clone()).await?;
        if def.retention_days == 0 {
            continue;
        }
        let Some((earliest, latest)) = metric_time_bounds(src, &def.name).await? else {
            continue;
        };
        let mut window_start = earliest;
        let step = ChronoDuration::seconds(STORE_MIGRATION_WINDOW_SECS);
        while window_start <= latest {
            if *cancel_rx.borrow() {
                return Err("migration canceled".to_string());
            }
            let window_end = window_start + step;
            let points = src
                .query(&Query {
                    metric_name: def.name.clone(),
                    start: window_start,
                    end: window_end,
                    order: Order::Asc,
                    ..Default::default()
                })
                .await?;
            if !points.is_empty() {
                let n = points.len() as i64;
                dst.write_batch(&points).await?;
                total_points += n;
                if let Some(ref mut cb) = observe {
                    cb(&def.name, i, total_defs, n);
                }
            }
            window_start = window_end;
        }
    }
    Ok(total_points)
}

async fn metric_time_bounds(
    src: &MetricStore,
    name: &str,
) -> Result<Option<(DateTime<Utc>, DateTime<Utc>)>, String> {
    let start = DateTime::UNIX_EPOCH;
    let end = Utc::now() + ChronoDuration::hours(24);
    let first = src
        .query(&Query {
            metric_name: name.to_string(),
            start,
            end,
            order: Order::Asc,
            limit: 1,
            ..Default::default()
        })
        .await?;
    let Some(f) = first.first() else {
        return Ok(None);
    };
    let last = src
        .query(&Query {
            metric_name: name.to_string(),
            start,
            end,
            order: Order::Desc,
            limit: 1,
            ..Default::default()
        })
        .await?;
    let Some(l) = last.first() else {
        return Ok(None);
    };
    Ok(Some((f.timestamp, l.timestamp)))
}
