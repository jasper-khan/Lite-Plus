use rusqlite::Connection;

/// Creates the full Lite-Plus 0.2.2 main SQLite database schema (all core and nodemgt tables).
/// Legacy historical migration tables (records, records_long_term, gpu_records, ping_records)
/// are intentionally omitted per the 0.2.2 baseline (metrics live in metrics.db).
pub fn init_schema(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(SCHEMA_SQL)
}

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS configs (
    key TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS users (
    uuid VARCHAR(36) PRIMARY KEY,
    username VARCHAR(50) NOT NULL UNIQUE,
    passwd VARCHAR(255) NOT NULL,
    sso_type VARCHAR(20) DEFAULT '',
    sso_id VARCHAR(100) DEFAULT '',
    two_factor VARCHAR(512) DEFAULT '',
    two_factor_counter INTEGER NOT NULL DEFAULT 0,
    language VARCHAR(32) NOT NULL DEFAULT '',
    color VARCHAR(16) NOT NULL DEFAULT '',
    avatar_version VARCHAR(64) NOT NULL DEFAULT '',
    created_at DATETIME,
    updated_at DATETIME
);

CREATE TABLE IF NOT EXISTS passkey_credentials (
    id VARCHAR(36) PRIMARY KEY,
    user_uuid VARCHAR(36) NOT NULL,
    rp_id VARCHAR(255) NOT NULL,
    credential_id VARCHAR(512) NOT NULL,
    name VARCHAR(100) NOT NULL,
    credential_data BLOB NOT NULL,
    aa_guid VARCHAR(64) NOT NULL DEFAULT '',
    created_at DATETIME,
    last_used_at DATETIME,
    creation_user_agent TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_passkey_credentials_user_uuid ON passkey_credentials(user_uuid);
CREATE UNIQUE INDEX IF NOT EXISTS ux_passkey_rp_credential ON passkey_credentials(rp_id, credential_id);

CREATE TABLE IF NOT EXISTS sessions (
    uuid VARCHAR(36),
    session VARCHAR(255) PRIMARY KEY NOT NULL,
    user_agent TEXT DEFAULT '',
    ip VARCHAR(100) DEFAULT '',
    login_method VARCHAR(50) DEFAULT '',
    latest_online DATETIME,
    latest_user_agent TEXT DEFAULT '',
    latest_ip VARCHAR(100) DEFAULT '',
    expires DATETIME NOT NULL,
    created_at DATETIME
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_sessions_session ON sessions(session);

CREATE TABLE IF NOT EXISTS clients (
    uuid VARCHAR(36) PRIMARY KEY,
    token VARCHAR(255) NOT NULL UNIQUE,
    previous_token VARCHAR(255) DEFAULT '',
    previous_token_expires_at DATETIME,
    name VARCHAR(100) DEFAULT '',
    cpu_name VARCHAR(100) DEFAULT '',
    virtualization VARCHAR(50) DEFAULT '',
    arch VARCHAR(50) DEFAULT '',
    cpu_cores INTEGER DEFAULT 0,
    cpu_physical_cores INTEGER DEFAULT 0,
    os VARCHAR(100) DEFAULT '',
    kernel_version VARCHAR(100) DEFAULT '',
    gpu_name VARCHAR(100) DEFAULT '',
    ipv4 VARCHAR(100) DEFAULT '',
    ipv6 VARCHAR(100) DEFAULT '',
    region VARCHAR(100) DEFAULT '',
    region_override VARCHAR(16) NOT NULL DEFAULT '',
    remark TEXT DEFAULT '',
    public_remark TEXT DEFAULT '',
    mem_total INTEGER DEFAULT 0,
    swap_total INTEGER DEFAULT 0,
    disk_total INTEGER DEFAULT 0,
    version VARCHAR(100) DEFAULT '',
    weight INTEGER DEFAULT 0,
    price REAL DEFAULT 0,
    billing_cycle INTEGER DEFAULT 0,
    auto_renewal INTEGER DEFAULT 0,
    currency VARCHAR(20) DEFAULT '$',
    expired_at DATETIME,
    expiry_timezone VARCHAR(64) NOT NULL DEFAULT 'Asia/Shanghai',
    "group" VARCHAR(100) DEFAULT '',
    tags TEXT DEFAULT '',
    bandwidth VARCHAR(64) NOT NULL DEFAULT '',
    hidden INTEGER DEFAULT 0,
    remote_protocol INTEGER DEFAULT 0,
    remote_control_enabled INTEGER DEFAULT 0,
    remote_control_protected INTEGER DEFAULT 0,
    mcp_full INTEGER DEFAULT 0,
    mcp_full_version INTEGER DEFAULT 0,
    firewall INTEGER DEFAULT 0,
    firewall_version INTEGER DEFAULT 0,
    service_protection INTEGER DEFAULT 0,
    service_protection_version INTEGER DEFAULT 0,
    traffic_limit INTEGER DEFAULT 0,
    traffic_limit_type VARCHAR(10) DEFAULT 'sum',
    traffic_reset_day INTEGER,
    traffic_reset_time VARCHAR(8) NOT NULL DEFAULT '00:00:00',
    traffic_reset_timezone VARCHAR(64) NOT NULL DEFAULT 'Asia/Shanghai',
    traffic_reset_allowance INTEGER NOT NULL DEFAULT 0,
    traffic_reset_cycle VARCHAR(64) NOT NULL DEFAULT '',
    created_at DATETIME,
    updated_at DATETIME
);
CREATE INDEX IF NOT EXISTS idx_clients_previous_token ON clients(previous_token);

CREATE TABLE IF NOT EXISTS client_deployment_profiles (
    client VARCHAR(36) PRIMARY KEY,
    config TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 0,
    delivery_status VARCHAR(16) NOT NULL DEFAULT '',
    delivery_error VARCHAR(512) NOT NULL DEFAULT '',
    saved_at DATETIME,
    delivery_updated_at DATETIME,
    sent_at DATETIME,
    finished_at DATETIME,
    created_at DATETIME,
    updated_at DATETIME
);

CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip VARCHAR(45) DEFAULT '',
    uuid VARCHAR(36) DEFAULT '',
    message TEXT NOT NULL,
    msg_type VARCHAR(20) NOT NULL,
    time DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_logs_time ON logs(time);
CREATE INDEX IF NOT EXISTS idx_logs_msg_type_time ON logs(msg_type, time);

CREATE TABLE IF NOT EXISTS clipboards (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    text TEXT DEFAULT '',
    name VARCHAR(255) DEFAULT '',
    weight INTEGER DEFAULT 0,
    remark TEXT DEFAULT '',
    created_at DATETIME,
    updated_at DATETIME
);

CREATE TABLE IF NOT EXISTS load_notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name VARCHAR(255) DEFAULT '',
    clients TEXT DEFAULT '[]',
    all_clients INTEGER NOT NULL DEFAULT 0,
    metric VARCHAR(50) NOT NULL DEFAULT 'cpu',
    threshold REAL NOT NULL DEFAULT 80.0,
    ratio REAL NOT NULL DEFAULT 0.8,
    interval INTEGER NOT NULL DEFAULT 15,
    last_notified DATETIME
);

CREATE TABLE IF NOT EXISTS load_notification_states (
    notification_id INTEGER NOT NULL,
    client VARCHAR(36) NOT NULL,
    rule_fingerprint VARCHAR(64) NOT NULL DEFAULT '',
    alert_active INTEGER NOT NULL DEFAULT 0,
    active_since DATETIME,
    last_evaluated_at DATETIME NOT NULL,
    latest_value REAL NOT NULL DEFAULT 0,
    matched_samples INTEGER NOT NULL DEFAULT 0,
    total_samples INTEGER NOT NULL DEFAULT 0,
    last_notified DATETIME,
    recovery_pending INTEGER NOT NULL DEFAULT 0,
    silenced_until DATETIME,
    silenced_forever INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME,
    updated_at DATETIME,
    PRIMARY KEY (notification_id, client)
);
CREATE INDEX IF NOT EXISTS idx_load_notification_states_alert_active ON load_notification_states(alert_active);

CREATE TABLE IF NOT EXISTS alert_silences (
    kind VARCHAR(32) NOT NULL,
    target VARCHAR(80) NOT NULL,
    label VARCHAR(255) NOT NULL DEFAULT '',
    silenced_until DATETIME,
    silenced_forever INTEGER NOT NULL DEFAULT 0,
    updated_at DATETIME,
    PRIMARY KEY (kind, target)
);

CREATE TABLE IF NOT EXISTS metric_cleanup_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind VARCHAR(32) NOT NULL,
    entity_id VARCHAR(128) NOT NULL DEFAULT '',
    task_id INTEGER NOT NULL DEFAULT 0,
    client VARCHAR(128) NOT NULL DEFAULT '',
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT DEFAULT '',
    created_at DATETIME,
    updated_at DATETIME
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_metric_cleanup_target ON metric_cleanup_jobs(kind, entity_id, task_id, client);

CREATE TABLE IF NOT EXISTS offline_notifications (
    client VARCHAR(36) NOT NULL UNIQUE,
    enable INTEGER DEFAULT 0,
    grace_period INTEGER NOT NULL DEFAULT 180,
    last_notified DATETIME
);

CREATE TABLE IF NOT EXISTS traffic_report_notifications (
    client VARCHAR(36) NOT NULL UNIQUE,
    enable INTEGER DEFAULT 0,
    daily INTEGER DEFAULT 0,
    weekly INTEGER DEFAULT 0,
    monthly INTEGER DEFAULT 0,
    include_traffic INTEGER DEFAULT 1,
    include_billing INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS traffic_daily_ledgers (
    client VARCHAR(36) NOT NULL,
    day VARCHAR(10) NOT NULL,
    up_bytes INTEGER NOT NULL DEFAULT 0,
    down_bytes INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME,
    updated_at DATETIME,
    PRIMARY KEY (client, day)
);
CREATE INDEX IF NOT EXISTS idx_traffic_daily_ledger_day ON traffic_daily_ledgers(day);

CREATE TABLE IF NOT EXISTS traffic_cycle_first_days (
    client VARCHAR(36) NOT NULL,
    cycle VARCHAR(64) NOT NULL,
    day VARCHAR(10) NOT NULL,
    up_bytes INTEGER NOT NULL DEFAULT 0,
    down_bytes INTEGER NOT NULL DEFAULT 0,
    covered_until DATETIME,
    sealed INTEGER NOT NULL DEFAULT 0,
    recovered INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME,
    updated_at DATETIME,
    PRIMARY KEY (client, cycle)
);
CREATE INDEX IF NOT EXISTS idx_traffic_cycle_first_days_day ON traffic_cycle_first_days(day);

CREATE TABLE IF NOT EXISTS traffic_calibration_adjustments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    calibration_id VARCHAR(32) NOT NULL,
    client VARCHAR(36) NOT NULL,
    cycle VARCHAR(64) NOT NULL,
    day VARCHAR(10) NOT NULL,
    up_delta INTEGER NOT NULL DEFAULT 0,
    down_delta INTEGER NOT NULL DEFAULT 0,
    target_up INTEGER NOT NULL DEFAULT 0,
    target_down INTEGER NOT NULL DEFAULT 0,
    operator VARCHAR(36) NOT NULL DEFAULT '',
    created_at DATETIME
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_traffic_calibration_day ON traffic_calibration_adjustments(calibration_id, day);

CREATE TABLE IF NOT EXISTS ping_tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    weight INTEGER NOT NULL DEFAULT 0,
    name VARCHAR(255) NOT NULL,
    clients TEXT DEFAULT '[]',
    all_clients INTEGER NOT NULL DEFAULT 0,
    type VARCHAR(12) NOT NULL DEFAULT 'icmp',
    target VARCHAR(255) NOT NULL,
    interval INTEGER NOT NULL DEFAULT 60
);
CREATE INDEX IF NOT EXISTS idx_ping_tasks_weight ON ping_tasks(weight);

CREATE TABLE IF NOT EXISTS ping_loss_notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client VARCHAR(36) NOT NULL,
    task_id INTEGER NOT NULL,
    enable INTEGER DEFAULT 0,
    loss_enabled INTEGER NOT NULL DEFAULT 0,
    window_seconds INTEGER NOT NULL DEFAULT 60,
    loss_threshold REAL NOT NULL DEFAULT 5.0,
    minimum_samples INTEGER NOT NULL DEFAULT 1,
    cooldown_seconds INTEGER NOT NULL DEFAULT 300,
    last_notified DATETIME,
    alert_active INTEGER NOT NULL DEFAULT 0,
    loss_incident_notified INTEGER NOT NULL DEFAULT 0,
    latency_enabled INTEGER NOT NULL DEFAULT 0,
    adaptive_baseline_enabled INTEGER NOT NULL DEFAULT 0,
    latency_window_seconds INTEGER NOT NULL DEFAULT 300,
    latency_minimum_samples INTEGER NOT NULL DEFAULT 3,
    latency_cooldown_seconds INTEGER NOT NULL DEFAULT 1800,
    fixed_baseline_ms REAL NOT NULL DEFAULT 0,
    low_latency_threshold_ms REAL NOT NULL DEFAULT 0,
    high_latency_threshold_ms REAL NOT NULL DEFAULT 0,
    adaptive_lower_deviation_percent REAL NOT NULL DEFAULT 20,
    adaptive_upper_deviation_percent REAL NOT NULL DEFAULT 20,
    baseline_window_seconds INTEGER NOT NULL DEFAULT 86400,
    baseline_minimum_samples INTEGER NOT NULL DEFAULT 30,
    latency_alert_state VARCHAR(16) NOT NULL DEFAULT 'normal',
    latency_incident_notified INTEGER NOT NULL DEFAULT 0,
    latency_active_since DATETIME,
    latency_last_notified DATETIME,
    latency_last_evaluated_at DATETIME,
    latency_latest_average_ms REAL NOT NULL DEFAULT 0,
    latency_successful_samples INTEGER NOT NULL DEFAULT 0,
    adaptive_baseline_ms REAL,
    adaptive_baseline_status VARCHAR(32) NOT NULL DEFAULT 'warming',
    adaptive_baseline_sample_count INTEGER NOT NULL DEFAULT 0,
    adaptive_baseline_updated_at DATETIME,
    adaptive_baseline_resume_at DATETIME,
    adaptive_baseline_fingerprint VARCHAR(255) NOT NULL DEFAULT '',
    adaptive_baseline_started_at DATETIME
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_ping_loss_notification_target ON ping_loss_notifications(client, task_id);

CREATE TABLE IF NOT EXISTS return_route_tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name VARCHAR(255) NOT NULL,
    client VARCHAR(36) NOT NULL,
    carrier VARCHAR(16) NOT NULL,
    region VARCHAR(64) NOT NULL,
    target VARCHAR(255) NOT NULL,
    ip_version INTEGER NOT NULL DEFAULT 4,
    expected_line VARCHAR(32) NOT NULL,
    protocol VARCHAR(12) NOT NULL DEFAULT 'icmp',
    interval INTEGER NOT NULL DEFAULT 180,
    switch_confirm INTEGER NOT NULL DEFAULT 2,
    recovery_confirm INTEGER NOT NULL DEFAULT 3,
    cooldown INTEGER NOT NULL DEFAULT 1800,
    notify INTEGER NOT NULL DEFAULT 1,
    notify_recovery INTEGER NOT NULL DEFAULT 1,
    mainland_reachability_enabled INTEGER NOT NULL DEFAULT 0,
    mainland_reachability_notify INTEGER NOT NULL DEFAULT 1,
    mainland_reachability_recovery_notify INTEGER NOT NULL DEFAULT 1,
    mainland_reachability_ping_task_id INTEGER,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at DATETIME,
    updated_at DATETIME
);
CREATE INDEX IF NOT EXISTS idx_return_route_tasks_client ON return_route_tasks(client);

CREATE TABLE IF NOT EXISTS return_route_templates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name VARCHAR(255) NOT NULL,
    carrier VARCHAR(16) NOT NULL,
    region VARCHAR(64) NOT NULL,
    target VARCHAR(255) NOT NULL,
    ip_version INTEGER NOT NULL DEFAULT 4,
    expected_line VARCHAR(32) NOT NULL,
    protocol VARCHAR(12) NOT NULL DEFAULT 'icmp',
    interval INTEGER NOT NULL DEFAULT 180,
    switch_confirm INTEGER NOT NULL DEFAULT 2,
    recovery_confirm INTEGER NOT NULL DEFAULT 3,
    cooldown INTEGER NOT NULL DEFAULT 1800,
    notify INTEGER NOT NULL DEFAULT 1,
    notify_recovery INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1,
    apply_to_new INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME,
    updated_at DATETIME
);

CREATE TABLE IF NOT EXISTS return_route_statuses (
    task_id INTEGER PRIMARY KEY,
    current_line VARCHAR(32) DEFAULT '',
    state VARCHAR(16) NOT NULL DEFAULT 'pending',
    confidence REAL NOT NULL DEFAULT 0,
    asn_path TEXT DEFAULT '[]',
    route_path TEXT DEFAULT '[]',
    candidate_line VARCHAR(32) DEFAULT '',
    candidate_count INTEGER NOT NULL DEFAULT 0,
    last_error VARCHAR(255) DEFAULT '',
    last_checked_at DATETIME,
    last_changed_at DATETIME,
    last_notified_at DATETIME,
    baseline_line VARCHAR(32) DEFAULT '',
    baseline_version INTEGER NOT NULL DEFAULT 0,
    baseline_route_signature TEXT DEFAULT '',
    baseline_terminal_ttl INTEGER NOT NULL DEFAULT 0,
    baseline_terminal_anchor VARCHAR(128) DEFAULT '',
    baseline_target_reached INTEGER NOT NULL DEFAULT 0,
    baseline_ready INTEGER NOT NULL DEFAULT 0,
    baseline_updated_at DATETIME,
    baseline_recent TEXT DEFAULT '',
    updated_at DATETIME
);

CREATE TABLE IF NOT EXISTS return_route_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id INTEGER NOT NULL,
    client VARCHAR(36) NOT NULL,
    task_name VARCHAR(255) DEFAULT '',
    carrier VARCHAR(16) DEFAULT '',
    region VARCHAR(64) DEFAULT '',
    target VARCHAR(255) DEFAULT '',
    ip_version INTEGER DEFAULT 4,
    expected_line VARCHAR(32) DEFAULT '',
    kind VARCHAR(32) NOT NULL,
    from_line VARCHAR(32) DEFAULT '',
    to_line VARCHAR(32) NOT NULL,
    confidence REAL NOT NULL DEFAULT 0,
    asn_path TEXT DEFAULT '[]',
    route_path TEXT DEFAULT '[]',
    detail TEXT DEFAULT '',
    occurred_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_return_route_events_task_id ON return_route_events(task_id);
CREATE INDEX IF NOT EXISTS idx_return_route_events_occurred_at ON return_route_events(occurred_at);

CREATE TABLE IF NOT EXISTS return_route_probe_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id INTEGER NOT NULL,
    client VARCHAR(36) NOT NULL,
    carrier VARCHAR(16) NOT NULL,
    ip_version INTEGER NOT NULL,
    outcome VARCHAR(24) NOT NULL,
    classified_line VARCHAR(32) DEFAULT '',
    line_state VARCHAR(16) DEFAULT '',
    route_signature TEXT DEFAULT '',
    terminal_ttl INTEGER NOT NULL DEFAULT 0,
    terminal_anchor VARCHAR(128) DEFAULT '',
    target_reached INTEGER NOT NULL DEFAULT 0,
    baseline_version INTEGER NOT NULL DEFAULT 0,
    checked_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rr_sample_task_time ON return_route_probe_samples(task_id, checked_at);
CREATE INDEX IF NOT EXISTS idx_rr_sample_client_time ON return_route_probe_samples(client, ip_version, checked_at);

CREATE TABLE IF NOT EXISTS return_route_reachability_statuses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client VARCHAR(36) NOT NULL,
    ip_version INTEGER NOT NULL,
    state VARCHAR(24) NOT NULL DEFAULT 'normal',
    display VARCHAR(24) NOT NULL DEFAULT '',
    failed_carriers TEXT DEFAULT '[]',
    carrier_evidence TEXT DEFAULT '',
    high_confidence INTEGER NOT NULL DEFAULT 0,
    abnormal_started_at DATETIME,
    last_changed_at DATETIME,
    last_notified_at DATETIME,
    updated_at DATETIME
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_rr_reachability_client_ip ON return_route_reachability_statuses(client, ip_version);

CREATE TABLE IF NOT EXISTS oidc_providers (
    name TEXT PRIMARY KEY NOT NULL UNIQUE,
    addition TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS message_sender_providers (
    name TEXT PRIMARY KEY NOT NULL UNIQUE,
    addition TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS theme_configurations (
    short TEXT PRIMARY KEY NOT NULL UNIQUE,
    data TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS billing_price_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client VARCHAR(36) NOT NULL,
    client_name VARCHAR(100) NOT NULL DEFAULT '',
    region VARCHAR(100) NOT NULL DEFAULT '',
    "group" VARCHAR(100) NOT NULL DEFAULT '',
    price_micros INTEGER NOT NULL,
    currency VARCHAR(20) NOT NULL,
    currency_valid INTEGER NOT NULL DEFAULT 0,
    fx_snapshot_id INTEGER,
    usd_price_micros INTEGER,
    billing_cycle_days INTEGER NOT NULL,
    expired_at DATETIME,
    effective_from DATETIME NOT NULL,
    effective_to DATETIME,
    source VARCHAR(24) NOT NULL,
    created_at DATETIME
);
CREATE INDEX IF NOT EXISTS idx_billing_price_versions_client ON billing_price_versions(client);

CREATE TABLE IF NOT EXISTS billing_fx_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider VARCHAR(32) NOT NULL,
    base_currency VARCHAR(3) NOT NULL DEFAULT 'USD',
    rates_json TEXT NOT NULL,
    fetched_at DATETIME NOT NULL,
    created_at DATETIME
);

CREATE TABLE IF NOT EXISTS billing_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    entry_key VARCHAR(160) NOT NULL UNIQUE,
    client VARCHAR(36) NOT NULL,
    client_name VARCHAR(100) NOT NULL DEFAULT '',
    type VARCHAR(24) NOT NULL,
    day VARCHAR(10) NOT NULL,
    occurred_at DATETIME NOT NULL,
    original_amount_micros INTEGER NOT NULL,
    original_currency VARCHAR(20) NOT NULL,
    fx_snapshot_id INTEGER,
    usd_amount_micros INTEGER,
    price_version_id INTEGER,
    reversal_of INTEGER,
    source_ref VARCHAR(128) NOT NULL DEFAULT '',
    note VARCHAR(500) NOT NULL DEFAULT '',
    operator VARCHAR(36) NOT NULL DEFAULT '',
    created_at DATETIME
);
CREATE INDEX IF NOT EXISTS idx_billing_entries_client ON billing_entries(client);

CREATE TABLE IF NOT EXISTS mcp_leases (
    id VARCHAR(64) PRIMARY KEY,
    owner_user_uuid VARCHAR(36) NOT NULL,
    owner_login_session_hash VARCHAR(64) NOT NULL,
    o_auth_client_id VARCHAR(128) NOT NULL,
    authorization_request_id VARCHAR(64) DEFAULT '',
    token_family_id VARCHAR(64) NOT NULL,
    target_uuids TEXT NOT NULL,
    all_nodes INTEGER NOT NULL DEFAULT 0,
    mode VARCHAR(16) NOT NULL DEFAULT 'full',
    note VARCHAR(200) DEFAULT '',
    max_concurrency INTEGER NOT NULL DEFAULT 4,
    status VARCHAR(24) NOT NULL,
    policy_version INTEGER NOT NULL DEFAULT 1,
    long_term INTEGER NOT NULL DEFAULT 0,
    revocation_reason VARCHAR(64) DEFAULT '',
    created_at DATETIME,
    expires_at DATETIME,
    revoked_at DATETIME
);

CREATE TABLE IF NOT EXISTS mcp_tokens (
    hash VARCHAR(64) PRIMARY KEY,
    kind VARCHAR(16) NOT NULL,
    family_id VARCHAR(64) NOT NULL,
    lease_id VARCHAR(64) DEFAULT '',
    client_id VARCHAR(128) NOT NULL,
    redirect_uri VARCHAR(512) DEFAULT '',
    code_challenge VARCHAR(128) DEFAULT '',
    code_challenge_method VARCHAR(16) DEFAULT '',
    resource VARCHAR(512) DEFAULT '',
    used INTEGER DEFAULT 0,
    expires_at DATETIME,
    created_at DATETIME
);

CREATE TABLE IF NOT EXISTS mcp_clients (
    client_id VARCHAR(128) PRIMARY KEY,
    client_name VARCHAR(120) DEFAULT '',
    redirect_uris TEXT DEFAULT '',
    token_endpoint_auth_method VARCHAR(64) NOT NULL DEFAULT 'none',
    created_at DATETIME
);

CREATE TABLE IF NOT EXISTS mcp_authorization_requests (
    id VARCHAR(64) PRIMARY KEY,
    client_id VARCHAR(128) NOT NULL,
    redirect_uri VARCHAR(512) NOT NULL,
    state VARCHAR(256) DEFAULT '',
    code_challenge VARCHAR(128) NOT NULL,
    code_challenge_method VARCHAR(16) NOT NULL,
    resource VARCHAR(512) DEFAULT '',
    scope VARCHAR(64) DEFAULT '',
    owner_user_uuid VARCHAR(36) DEFAULT '',
    status VARCHAR(24) NOT NULL,
    created_at DATETIME,
    expires_at DATETIME
);

CREATE TABLE IF NOT EXISTS mcp_operations (
    id VARCHAR(64) PRIMARY KEY,
    lease_id VARCHAR(64) NOT NULL,
    agent_uuid VARCHAR(36) NOT NULL,
    tool_name VARCHAR(64) NOT NULL,
    client_request_id VARCHAR(128) DEFAULT '',
    idempotency_key VARCHAR(128) DEFAULT '',
    request_digest VARCHAR(64) DEFAULT '',
    state VARCHAR(24) NOT NULL,
    exit_code INTEGER DEFAULT 0,
    output TEXT DEFAULT '',
    truncated INTEGER DEFAULT 0,
    deadline DATETIME,
    started_at DATETIME,
    finished_at DATETIME,
    created_at DATETIME
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_mcp_operations_lease_idem
    ON mcp_operations(lease_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL AND idempotency_key != '';

CREATE TABLE IF NOT EXISTS tasks (
    task_id VARCHAR(36) PRIMARY KEY NOT NULL UNIQUE,
    clients TEXT DEFAULT '[]',
    command TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS task_results (
    task_id VARCHAR(36),
    client VARCHAR(36),
    result TEXT DEFAULT '',
    exit_code INTEGER,
    finished_at DATETIME,
    created_at DATETIME
);
CREATE INDEX IF NOT EXISTS idx_task_results_task_id ON task_results(task_id);

CREATE TABLE IF NOT EXISTS scheduled_execs (
    id VARCHAR(32) PRIMARY KEY,
    name VARCHAR(64) NOT NULL,
    command TEXT NOT NULL,
    clients TEXT DEFAULT '[]',
    owner_user_uuid VARCHAR(36) NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0,
    disabled_reason VARCHAR(32) DEFAULT '',
    kind VARCHAR(16) NOT NULL,
    interval_minutes INTEGER DEFAULT 0,
    time_of_day VARCHAR(5) DEFAULT '',
    weekday INTEGER DEFAULT 0,
    weekdays VARCHAR(32) DEFAULT '',
    month_day INTEGER DEFAULT 0,
    last_run_at DATETIME,
    next_run_at DATETIME,
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME,
    updated_at DATETIME
);

CREATE TABLE IF NOT EXISTS scheduled_exec_runs (
    id VARCHAR(32) PRIMARY KEY,
    schedule_id VARCHAR(32) NOT NULL,
    task_id VARCHAR(36) DEFAULT '',
    status VARCHAR(16) NOT NULL,
    note VARCHAR(32) DEFAULT '',
    sent INTEGER DEFAULT 0,
    queued INTEGER DEFAULT 0,
    offline INTEGER DEFAULT 0,
    failed INTEGER DEFAULT 0,
    started_at DATETIME
);

CREATE TABLE IF NOT EXISTS client_firewall_intents (
    client VARCHAR(36) PRIMARY KEY,
    revision INTEGER NOT NULL DEFAULT 0,
    block_ping4 INTEGER NOT NULL DEFAULT 0,
    block_ping6 INTEGER NOT NULL DEFAULT 0,
    default_deny4 INTEGER NOT NULL DEFAULT 0,
    default_deny6 INTEGER NOT NULL DEFAULT 0,
    ssh_port VARCHAR(16) NOT NULL DEFAULT '',
    omit_keep VARCHAR(256) NOT NULL DEFAULT '',
    rules_json TEXT NOT NULL DEFAULT '[]',
    delivery_status VARCHAR(16) NOT NULL DEFAULT '',
    delivery_error VARCHAR(512) NOT NULL DEFAULT '',
    applied_revision INTEGER NOT NULL DEFAULT 0,
    snapshot_json TEXT NOT NULL DEFAULT '',
    snapshot_at DATETIME,
    delivery_updated_at DATETIME,
    created_at DATETIME,
    updated_at DATETIME
);

CREATE TABLE IF NOT EXISTS client_protection_configs (
    client VARCHAR(36) PRIMARY KEY,
    revision INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 0,
    runtime_wanted INTEGER NOT NULL DEFAULT 0,
    whitelist_json TEXT NOT NULL DEFAULT '[]',
    sources_json TEXT NOT NULL DEFAULT '[]',
    policies_json TEXT NOT NULL DEFAULT '[]',
    delivery_status VARCHAR(16) NOT NULL DEFAULT '',
    delivery_error VARCHAR(512) NOT NULL DEFAULT '',
    applied_revision INTEGER NOT NULL DEFAULT 0,
    capability_json TEXT NOT NULL DEFAULT '',
    capability_at DATETIME,
    report_json TEXT NOT NULL DEFAULT '',
    delivery_updated_at DATETIME,
    created_at DATETIME,
    updated_at DATETIME
);

CREATE TABLE IF NOT EXISTS protection_groups (
    id VARCHAR(36) PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    revision INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME,
    updated_at DATETIME
);

CREATE TABLE IF NOT EXISTS protection_group_members (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id VARCHAR(36) NOT NULL,
    client VARCHAR(36) NOT NULL,
    applied_revision INTEGER NOT NULL DEFAULT 0,
    delivery_status VARCHAR(16) NOT NULL DEFAULT '',
    delivery_error VARCHAR(512) NOT NULL DEFAULT '',
    updated_at DATETIME
);
CREATE UNIQUE INDEX IF NOT EXISTS uidx_prot_member ON protection_group_members(group_id, client);

CREATE TABLE IF NOT EXISTS protection_group_leaves (
    group_id VARCHAR(36) NOT NULL,
    client VARCHAR(36) NOT NULL,
    revision INTEGER NOT NULL DEFAULT 0,
    delivery_status VARCHAR(16) NOT NULL DEFAULT '',
    delivery_error VARCHAR(512) NOT NULL DEFAULT '',
    delivery_updated_at DATETIME,
    created_at DATETIME,
    PRIMARY KEY (group_id, client)
);

CREATE TABLE IF NOT EXISTS protection_bans (
    ban_id VARCHAR(128) PRIMARY KEY,
    event_id VARCHAR(128) NOT NULL UNIQUE,
    ip VARCHAR(64) NOT NULL,
    source_node VARCHAR(36) NOT NULL,
    policy_id VARCHAR(36) NOT NULL DEFAULT '',
    reason_type VARCHAR(32) NOT NULL,
    created_at DATETIME,
    expires_at DATETIME,
    group_id VARCHAR(36) NOT NULL DEFAULT '',
    status VARCHAR(16) NOT NULL DEFAULT 'active',
    revoked_revision INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_protection_bans_ip ON protection_bans(ip);
CREATE INDEX IF NOT EXISTS idx_protection_bans_source_node ON protection_bans(source_node);
CREATE INDEX IF NOT EXISTS idx_protection_bans_group_id ON protection_bans(group_id);
CREATE INDEX IF NOT EXISTS idx_protection_bans_status ON protection_bans(status);

CREATE TABLE IF NOT EXISTS protection_revokes (
    group_id VARCHAR(36) NOT NULL,
    ip VARCHAR(64) NOT NULL,
    revision INTEGER NOT NULL DEFAULT 0,
    reset_at DATETIME,
    PRIMARY KEY (group_id, ip)
);

CREATE TABLE IF NOT EXISTS protection_upgrade_ops (
    id VARCHAR(36) PRIMARY KEY,
    client VARCHAR(36) NOT NULL,
    phase VARCHAR(24) NOT NULL,
    started_at DATETIME,
    finished_at DATETIME,
    result VARCHAR(24) NOT NULL DEFAULT '',
    error VARCHAR(512) NOT NULL DEFAULT '',
    request_id VARCHAR(32) NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_protection_upgrade_ops_client ON protection_upgrade_ops(client);

-- Nodemgt 23 tables (1:1 with nodemgt/models/models.go)
CREATE TABLE IF NOT EXISTS nodemgt_inbounds (
    id VARCHAR(36) PRIMARY KEY,
    node_uuid VARCHAR(36) NOT NULL,
    core VARCHAR(16) NOT NULL,
    name VARCHAR(100) NOT NULL,
    protocol VARCHAR(32) NOT NULL,
    listen VARCHAR(128) NOT NULL DEFAULT '0.0.0.0',
    port INTEGER NOT NULL,
    sort_index INTEGER NOT NULL DEFAULT 0,
    settings_json TEXT DEFAULT '',
    stream_json TEXT DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    revision INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME,
    updated_at DATETIME
);
CREATE INDEX IF NOT EXISTS idx_nodemgt_inbounds_node_uuid ON nodemgt_inbounds(node_uuid);

CREATE TABLE IF NOT EXISTS nodemgt_outbounds (
    id VARCHAR(36) PRIMARY KEY,
    node_uuid VARCHAR(36) NOT NULL,
    core VARCHAR(16) NOT NULL,
    name VARCHAR(100) NOT NULL,
    protocol VARCHAR(32) NOT NULL,
    settings_json TEXT DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    revision INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME,
    updated_at DATETIME
);

CREATE TABLE IF NOT EXISTS nodemgt_routes (
    id VARCHAR(36) PRIMARY KEY,
    node_uuid VARCHAR(36) NOT NULL,
    name VARCHAR(100) NOT NULL,
    priority INTEGER NOT NULL DEFAULT 0,
    rule_json TEXT DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    revision INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME,
    updated_at DATETIME
);

CREATE TABLE IF NOT EXISTS nodemgt_forward_chains (
    id VARCHAR(36) PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    strategy VARCHAR(16) NOT NULL DEFAULT 'none',
    backup_direct INTEGER NOT NULL DEFAULT 0,
    fallback_direct INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    revision INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME,
    updated_at DATETIME
);

CREATE TABLE IF NOT EXISTS nodemgt_forward_landings (
    id VARCHAR(36) PRIMARY KEY,
    chain_id VARCHAR(36) NOT NULL,
    landing_inbound_id VARCHAR(36) NOT NULL,
    sort_index INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME,
    updated_at DATETIME
);

CREATE TABLE IF NOT EXISTS nodemgt_forward_links (
    id VARCHAR(36) PRIMARY KEY,
    chain_id VARCHAR(36) NOT NULL,
    source_inbound_id VARCHAR(36) NOT NULL UNIQUE,
    outbound_id VARCHAR(36) DEFAULT '',
    route_id VARCHAR(36) DEFAULT '',
    sort_index INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME,
    updated_at DATETIME
);

CREATE TABLE IF NOT EXISTS nodemgt_grants (
    id VARCHAR(36) PRIMARY KEY,
    user_id VARCHAR(36) NOT NULL,
    inbound_id VARCHAR(36) NOT NULL,
    created_at DATETIME
);

CREATE TABLE IF NOT EXISTS nodemgt_node_users (
    id VARCHAR(36) PRIMARY KEY,
    node_uuid VARCHAR(36) NOT NULL,
    username VARCHAR(100) NOT NULL,
    display_name VARCHAR(100) DEFAULT '',
    kind VARCHAR(16) NOT NULL DEFAULT '',
    status VARCHAR(16) NOT NULL DEFAULT 'active',
    expires_at DATETIME,
    traffic_reset_day INTEGER NOT NULL DEFAULT 0,
    traffic_reset_cycle VARCHAR(64) DEFAULT '',
    rate_limit_bps INTEGER NOT NULL DEFAULT 0,
    device_limit INTEGER NOT NULL DEFAULT 0,
    quota_bytes INTEGER NOT NULL DEFAULT 0,
    used_bytes INTEGER NOT NULL DEFAULT 0,
    last_usage_op VARCHAR(96) NOT NULL DEFAULT '',
    flow VARCHAR(64) DEFAULT '',
    shared_pool_id VARCHAR(36) DEFAULT '',
    last_seen_at DATETIME,
    ips_cleared_at DATETIME,
    created_at DATETIME,
    updated_at DATETIME
);

CREATE TABLE IF NOT EXISTS nodemgt_credentials (
    id VARCHAR(36) PRIMARY KEY,
    user_id VARCHAR(36) NOT NULL,
    kind VARCHAR(16) NOT NULL,
    secret_hash VARCHAR(128) NOT NULL,
    secret_hint VARCHAR(16) DEFAULT '',
    secret_material TEXT DEFAULT '',
    uuid VARCHAR(36) DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    expires_at DATETIME,
    created_at DATETIME,
    updated_at DATETIME
);

CREATE TABLE IF NOT EXISTS nodemgt_plans (
    id VARCHAR(36) PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    traffic_bytes INTEGER NOT NULL DEFAULT 0,
    duration_days INTEGER NOT NULL DEFAULT 30,
    rate_limit_bps INTEGER NOT NULL DEFAULT 0,
    device_limit INTEGER NOT NULL DEFAULT 0,
    shared_pool INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME,
    updated_at DATETIME
);

CREATE TABLE IF NOT EXISTS nodemgt_assignments (
    id VARCHAR(36) PRIMARY KEY,
    user_id VARCHAR(36) NOT NULL,
    plan_id VARCHAR(36) NOT NULL,
    starts_at DATETIME,
    ends_at DATETIME,
    traffic_bytes INTEGER NOT NULL DEFAULT 0,
    rate_limit_bps INTEGER NOT NULL DEFAULT 0,
    device_limit INTEGER NOT NULL DEFAULT 0,
    operation_id VARCHAR(64) UNIQUE,
    created_at DATETIME,
    updated_at DATETIME
);

CREATE TABLE IF NOT EXISTS nodemgt_quota_ledger (
    id VARCHAR(36) PRIMARY KEY,
    user_id VARCHAR(36) NOT NULL,
    delta INTEGER NOT NULL,
    reason VARCHAR(32) NOT NULL,
    op_id VARCHAR(64) UNIQUE,
    created_at DATETIME
);

CREATE TABLE IF NOT EXISTS nodemgt_subscriptions (
    id VARCHAR(36) PRIMARY KEY,
    user_id VARCHAR(36) NOT NULL,
    token TEXT NOT NULL,
    token_hash VARCHAR(64) DEFAULT '',
    format VARCHAR(16) NOT NULL DEFAULT 'xray',
    auto_detect INTEGER NOT NULL DEFAULT 0,
    extra_urls TEXT DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at DATETIME,
    updated_at DATETIME
);

CREATE TABLE IF NOT EXISTS nodemgt_subscription_templates (
    id VARCHAR(36) PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    kind VARCHAR(16) NOT NULL,
    content TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1,
    created_at DATETIME,
    updated_at DATETIME
);

CREATE TABLE IF NOT EXISTS nodemgt_subscription_template_bindings (
    id VARCHAR(36) PRIMARY KEY,
    scope VARCHAR(16) NOT NULL,
    scope_id VARCHAR(36) NOT NULL,
    client VARCHAR(16) NOT NULL,
    template_id VARCHAR(36) NOT NULL,
    updated_at DATETIME
);
CREATE UNIQUE INDEX IF NOT EXISTS subtpl_scope_client ON nodemgt_subscription_template_bindings(scope, scope_id, client);

CREATE TABLE IF NOT EXISTS nodemgt_user_extra_links (
    id VARCHAR(36) PRIMARY KEY,
    user_id VARCHAR(36) NOT NULL,
    kind VARCHAR(16) NOT NULL DEFAULT 'link',
    value TEXT NOT NULL,
    remark VARCHAR(200) DEFAULT '',
    name_prefix VARCHAR(64) DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    expires_at DATETIME,
    sort_index INTEGER NOT NULL DEFAULT 0,
    last_fetch_at DATETIME,
    last_fetch_error VARCHAR(512) DEFAULT '',
    created_at DATETIME
);

CREATE TABLE IF NOT EXISTS nodemgt_root_certs (
    id VARCHAR(36) PRIMARY KEY,
    domain VARCHAR(253) NOT NULL UNIQUE,
    key_pem TEXT DEFAULT '',
    chain_pem TEXT DEFAULT '',
    fingerprint VARCHAR(128) DEFAULT '',
    issuer VARCHAR(64) NOT NULL DEFAULT '',
    not_after DATETIME,
    auto_renew INTEGER NOT NULL DEFAULT 1,
    status VARCHAR(16) NOT NULL DEFAULT 'pending',
    last_error VARCHAR(512) DEFAULT '',
    created_at DATETIME,
    updated_at DATETIME
);

CREATE TABLE IF NOT EXISTS nodemgt_certs (
    id VARCHAR(36) PRIMARY KEY,
    node_uuid VARCHAR(36) NOT NULL,
    domain VARCHAR(253) NOT NULL,
    root_cert_id VARCHAR(36) DEFAULT '',
    share_domain VARCHAR(253) NOT NULL DEFAULT '',
    cover_wildcard INTEGER NOT NULL DEFAULT 0,
    source VARCHAR(16) NOT NULL DEFAULT 'acme',
    issuer VARCHAR(64) NOT NULL DEFAULT '',
    fingerprint VARCHAR(128) DEFAULT '',
    not_after DATETIME,
    auto_renew INTEGER NOT NULL DEFAULT 1,
    cert_path VARCHAR(512) DEFAULT '',
    key_path VARCHAR(512) DEFAULT '',
    chain_pem TEXT DEFAULT '',
    status VARCHAR(16) NOT NULL DEFAULT 'pending',
    last_error VARCHAR(512) DEFAULT '',
    created_at DATETIME,
    updated_at DATETIME
);

CREATE TABLE IF NOT EXISTS nodemgt_control_commands (
    id VARCHAR(36) PRIMARY KEY,
    operation_id VARCHAR(64) NOT NULL UNIQUE,
    node_uuid VARCHAR(36) NOT NULL,
    kind VARCHAR(32) NOT NULL,
    payload_json TEXT DEFAULT '',
    status VARCHAR(16) NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error VARCHAR(512) DEFAULT '',
    acked_at DATETIME,
    created_at DATETIME,
    updated_at DATETIME
);

CREATE TABLE IF NOT EXISTS nodemgt_audit_events (
    id VARCHAR(36) PRIMARY KEY,
    actor VARCHAR(100) NOT NULL,
    action VARCHAR(64) NOT NULL,
    target VARCHAR(128) DEFAULT '',
    detail TEXT DEFAULT '',
    created_at DATETIME
);

CREATE TABLE IF NOT EXISTS nodemgt_settings (
    key VARCHAR(64) PRIMARY KEY,
    value TEXT DEFAULT '',
    updated_at DATETIME
);

CREATE TABLE IF NOT EXISTS nodemgt_node_profiles (
    node_uuid VARCHAR(36) PRIMARY KEY,
    dial_stack VARCHAR(32) NOT NULL DEFAULT 'dual',
    updated_at DATETIME
);

CREATE TABLE IF NOT EXISTS nodemgt_user_ips (
    id VARCHAR(36) PRIMARY KEY,
    user_id VARCHAR(36) NOT NULL,
    ip VARCHAR(64) NOT NULL,
    node_uuid VARCHAR(36) NOT NULL,
    seen_at DATETIME,
    created_at DATETIME
);
CREATE UNIQUE INDEX IF NOT EXISTS uid_ip_node ON nodemgt_user_ips(user_id, ip, node_uuid);

-- Secondary indexes matching Go GORM AutoMigrate (56 main + 25 nodemgt = 81)
CREATE INDEX IF NOT EXISTS idx_load_notification_states_notification_id ON load_notification_states(notification_id);
CREATE INDEX IF NOT EXISTS idx_load_notification_states_client ON load_notification_states(client);
CREATE INDEX IF NOT EXISTS idx_load_notification_states_last_evaluated_at ON load_notification_states(last_evaluated_at);
CREATE INDEX IF NOT EXISTS idx_load_notification_states_recovery_pending ON load_notification_states(recovery_pending);
CREATE INDEX IF NOT EXISTS idx_offline_notifications_client ON offline_notifications(client);
CREATE INDEX IF NOT EXISTS idx_traffic_report_notifications_client ON traffic_report_notifications(client);
CREATE INDEX IF NOT EXISTS idx_traffic_calibration_adjustments_calibration_id ON traffic_calibration_adjustments(calibration_id);
CREATE INDEX IF NOT EXISTS idx_traffic_calibration_adjustments_client ON traffic_calibration_adjustments(client);
CREATE INDEX IF NOT EXISTS idx_traffic_calibration_adjustments_cycle ON traffic_calibration_adjustments(cycle);
CREATE INDEX IF NOT EXISTS idx_traffic_calibration_adjustments_day ON traffic_calibration_adjustments(day);
CREATE INDEX IF NOT EXISTS idx_traffic_calibration_adjustments_created_at ON traffic_calibration_adjustments(created_at);
CREATE INDEX IF NOT EXISTS idx_ping_tasks_name ON ping_tasks(name);
CREATE INDEX IF NOT EXISTS idx_return_route_events_client ON return_route_events(client);
CREATE INDEX IF NOT EXISTS idx_return_route_events_carrier ON return_route_events(carrier);
CREATE INDEX IF NOT EXISTS idx_return_route_events_region ON return_route_events(region);
CREATE INDEX IF NOT EXISTS idx_return_route_events_expected_line ON return_route_events(expected_line);
CREATE INDEX IF NOT EXISTS idx_return_route_events_kind ON return_route_events(kind);
CREATE INDEX IF NOT EXISTS idx_return_route_events_to_line ON return_route_events(to_line);
CREATE INDEX IF NOT EXISTS idx_billing_price_versions_fx_snapshot_id ON billing_price_versions(fx_snapshot_id);
CREATE INDEX IF NOT EXISTS idx_billing_price_versions_effective_from ON billing_price_versions(effective_from);
CREATE INDEX IF NOT EXISTS idx_billing_price_versions_effective_to ON billing_price_versions(effective_to);
CREATE INDEX IF NOT EXISTS idx_billing_fx_snapshots_fetched_at ON billing_fx_snapshots(fetched_at);
CREATE INDEX IF NOT EXISTS idx_billing_entries_type ON billing_entries(type);
CREATE INDEX IF NOT EXISTS idx_billing_entries_day ON billing_entries(day);
CREATE INDEX IF NOT EXISTS idx_billing_entries_occurred_at ON billing_entries(occurred_at);
CREATE INDEX IF NOT EXISTS idx_billing_entries_original_currency ON billing_entries(original_currency);
CREATE INDEX IF NOT EXISTS idx_billing_entries_fx_snapshot_id ON billing_entries(fx_snapshot_id);
CREATE INDEX IF NOT EXISTS idx_billing_entries_price_version_id ON billing_entries(price_version_id);
CREATE INDEX IF NOT EXISTS idx_billing_entries_reversal_of ON billing_entries(reversal_of);
CREATE INDEX IF NOT EXISTS idx_billing_entries_source_ref ON billing_entries(source_ref);
CREATE INDEX IF NOT EXISTS idx_mcp_leases_owner_user_uuid ON mcp_leases(owner_user_uuid);
CREATE INDEX IF NOT EXISTS idx_mcp_leases_owner_login_session_hash ON mcp_leases(owner_login_session_hash);
CREATE INDEX IF NOT EXISTS idx_mcp_leases_o_auth_client_id ON mcp_leases(o_auth_client_id);
CREATE INDEX IF NOT EXISTS idx_mcp_leases_token_family_id ON mcp_leases(token_family_id);
CREATE INDEX IF NOT EXISTS idx_mcp_leases_status ON mcp_leases(status);
CREATE INDEX IF NOT EXISTS idx_mcp_leases_expires_at ON mcp_leases(expires_at);
CREATE INDEX IF NOT EXISTS idx_mcp_tokens_kind ON mcp_tokens(kind);
CREATE INDEX IF NOT EXISTS idx_mcp_tokens_family_id ON mcp_tokens(family_id);
CREATE INDEX IF NOT EXISTS idx_mcp_tokens_lease_id ON mcp_tokens(lease_id);
CREATE INDEX IF NOT EXISTS idx_mcp_tokens_client_id ON mcp_tokens(client_id);
CREATE INDEX IF NOT EXISTS idx_mcp_tokens_expires_at ON mcp_tokens(expires_at);
CREATE INDEX IF NOT EXISTS idx_mcp_authorization_requests_client_id ON mcp_authorization_requests(client_id);
CREATE INDEX IF NOT EXISTS idx_mcp_authorization_requests_owner_user_uuid ON mcp_authorization_requests(owner_user_uuid);
CREATE INDEX IF NOT EXISTS idx_mcp_authorization_requests_status ON mcp_authorization_requests(status);
CREATE INDEX IF NOT EXISTS idx_mcp_operations_lease_id ON mcp_operations(lease_id);
CREATE INDEX IF NOT EXISTS idx_mcp_operations_agent_uuid ON mcp_operations(agent_uuid);
CREATE INDEX IF NOT EXISTS idx_mcp_operations_idempotency_key ON mcp_operations(idempotency_key);
CREATE INDEX IF NOT EXISTS idx_mcp_operations_state ON mcp_operations(state);
CREATE INDEX IF NOT EXISTS idx_scheduled_execs_owner_user_uuid ON scheduled_execs(owner_user_uuid);
CREATE INDEX IF NOT EXISTS idx_scheduled_execs_enabled ON scheduled_execs(enabled);
CREATE INDEX IF NOT EXISTS idx_scheduled_execs_next_run_at ON scheduled_execs(next_run_at);
CREATE INDEX IF NOT EXISTS idx_scheduled_execs_sort_order ON scheduled_execs(sort_order);
CREATE INDEX IF NOT EXISTS idx_scheduled_exec_runs_schedule_id ON scheduled_exec_runs(schedule_id);
CREATE INDEX IF NOT EXISTS idx_scheduled_exec_runs_task_id ON scheduled_exec_runs(task_id);
CREATE INDEX IF NOT EXISTS idx_scheduled_exec_runs_started_at ON scheduled_exec_runs(started_at);
CREATE INDEX IF NOT EXISTS idx_protection_bans_expires_at ON protection_bans(expires_at);
CREATE INDEX IF NOT EXISTS idx_nodemgt_inbounds_sort_index ON nodemgt_inbounds(sort_index);
CREATE INDEX IF NOT EXISTS idx_nodemgt_outbounds_node_uuid ON nodemgt_outbounds(node_uuid);
CREATE INDEX IF NOT EXISTS idx_nodemgt_routes_node_uuid ON nodemgt_routes(node_uuid);
CREATE INDEX IF NOT EXISTS idx_nodemgt_forward_landings_chain_id ON nodemgt_forward_landings(chain_id);
CREATE INDEX IF NOT EXISTS idx_nodemgt_forward_landings_landing_inbound_id ON nodemgt_forward_landings(landing_inbound_id);
CREATE INDEX IF NOT EXISTS idx_nodemgt_forward_links_chain_id ON nodemgt_forward_links(chain_id);
CREATE INDEX IF NOT EXISTS idx_nodemgt_forward_links_outbound_id ON nodemgt_forward_links(outbound_id);
CREATE INDEX IF NOT EXISTS idx_nodemgt_forward_links_route_id ON nodemgt_forward_links(route_id);
CREATE INDEX IF NOT EXISTS idx_nodemgt_grants_user_id ON nodemgt_grants(user_id);
CREATE INDEX IF NOT EXISTS idx_nodemgt_grants_inbound_id ON nodemgt_grants(inbound_id);
CREATE INDEX IF NOT EXISTS idx_nodemgt_node_users_node_uuid ON nodemgt_node_users(node_uuid);
CREATE INDEX IF NOT EXISTS idx_nodemgt_node_users_shared_pool_id ON nodemgt_node_users(shared_pool_id);
CREATE INDEX IF NOT EXISTS idx_nodemgt_credentials_user_id ON nodemgt_credentials(user_id);
CREATE INDEX IF NOT EXISTS idx_nodemgt_assignments_user_id ON nodemgt_assignments(user_id);
CREATE INDEX IF NOT EXISTS idx_nodemgt_assignments_plan_id ON nodemgt_assignments(plan_id);
CREATE INDEX IF NOT EXISTS idx_nodemgt_quota_ledger_user_id ON nodemgt_quota_ledger(user_id);
CREATE INDEX IF NOT EXISTS idx_nodemgt_subscriptions_user_id ON nodemgt_subscriptions(user_id);
CREATE INDEX IF NOT EXISTS idx_nodemgt_subscriptions_token_hash ON nodemgt_subscriptions(token_hash);
CREATE INDEX IF NOT EXISTS idx_nodemgt_subscription_template_bindings_template_id ON nodemgt_subscription_template_bindings(template_id);
CREATE INDEX IF NOT EXISTS idx_nodemgt_user_extra_links_user_id ON nodemgt_user_extra_links(user_id);
CREATE INDEX IF NOT EXISTS idx_nodemgt_user_extra_links_sort_index ON nodemgt_user_extra_links(sort_index);
CREATE INDEX IF NOT EXISTS idx_nodemgt_certs_node_uuid ON nodemgt_certs(node_uuid);
CREATE INDEX IF NOT EXISTS idx_nodemgt_certs_root_cert_id ON nodemgt_certs(root_cert_id);
CREATE INDEX IF NOT EXISTS idx_nodemgt_control_commands_node_uuid ON nodemgt_control_commands(node_uuid);
CREATE INDEX IF NOT EXISTS idx_nodemgt_user_ips_node_uuid ON nodemgt_user_ips(node_uuid);
"#;
