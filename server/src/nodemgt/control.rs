use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{oneshot, Mutex as AsyncMutex};

use crate::database::metricstore::MetricStoreService;
use crate::nodemgt::cert;
use crate::nodemgt::models::*;
use crate::nodemgt::store::snapshot::node_snapshot_conn;
use crate::nodemgt::store::{enqueue_command_conn, NodeMgtStore, StoreError, StoreResult};
use crate::protocol::v2;
use crate::utils::{random, secretcrypt};
use crate::web::agent::AgentHub;

pub const CERT_RENEW_WINDOW_DAYS: i64 = 30;
pub const CERT_RENEW_FAIL_BACKOFF_HOURS: i64 = 6;
const CERT_RENEW_PENDING_AGE_HOURS: i64 = 24;

const DEFAULT_MASTER_PROBE_TIMEOUT: Duration = Duration::from_secs(9);
const MIN_MASTER_PROBE_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_MASTER_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Default)]
pub struct ControlResult {
    pub node_uuid: String,
    pub operation_id: String,
    pub status: String,
    pub error: String,
    pub csr_pem: String,
    pub cert_id: String,
    pub domain: String,
    pub fingerprint: String,
    pub issuer: String,
    pub not_after: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OutboundProbeResult {
    pub ok: bool,
    pub latency_ms: i64,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub status_code: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

struct ProbeWaiter {
    node_uuid: String,
    tx: oneshot::Sender<OutboundProbeResult>,
}

struct ProbeWaitGuard<'a> {
    waiters: &'a Mutex<HashMap<String, ProbeWaiter>>,
    op_id: String,
}

impl Drop for ProbeWaitGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut g) = self.waiters.lock() {
            g.remove(&self.op_id);
        }
    }
}

pub struct NodeMgtControl {
    pub store: Arc<NodeMgtStore>,
    pub agent_hub: Arc<AgentHub>,
    pub metrics: Arc<MetricStoreService>,
    probe_waiters: Mutex<HashMap<String, ProbeWaiter>>,
    renew_mu: AsyncMutex<()>,
}

impl NodeMgtControl {
    pub fn new(
        store: Arc<NodeMgtStore>,
        agent_hub: Arc<AgentHub>,
        metrics: Arc<MetricStoreService>,
    ) -> Arc<Self> {
        Arc::new(Self {
            store,
            agent_hub,
            metrics,
            probe_waiters: Mutex::new(HashMap::new()),
            renew_mu: AsyncMutex::new(()),
        })
    }

    fn is_agent_online(&self, node_uuid: &str) -> bool {
        self.agent_hub.get_connected_client(node_uuid).is_some()
            || self.agent_hub.is_present(node_uuid)
    }

    // -----------------------------------------------------------------------
    // Config / Quota / Command push (1:1 nodemgt/control/control.go)
    // -----------------------------------------------------------------------

    pub fn enqueue_apply_config(&self, node_uuid: &str) -> StoreResult<()> {
        self.enqueue_apply_config_op(node_uuid).map(|_| ())
    }

    pub fn enqueue_apply_config_op(&self, node_uuid: &str) -> StoreResult<String> {
        if node_uuid.trim().is_empty() {
            return Ok(String::new());
        }
        let snap = self.store.node_snapshot(node_uuid)?;
        let payload = serde_json::to_string(&snap)
            .map_err(|e| StoreError::internal(format!("marshal snapshot: {e}")))?;
        let mut cmd = ControlCommand {
            node_uuid: node_uuid.to_string(),
            kind: "applyConfig".to_string(),
            payload_json: payload,
            status: CMD_PENDING.to_string(),
            ..Default::default()
        };
        self.store.enqueue_command(&mut cmd)?;
        Ok(cmd.operation_id)
    }

    pub fn enqueue_sync_quota(&self, node_uuid: &str, operation_id: &str) -> StoreResult<()> {
        if node_uuid.trim().is_empty() {
            return Ok(());
        }
        let snap = self.store.node_snapshot(node_uuid)?;
        let payload = serde_json::to_string(&snap)
            .map_err(|e| StoreError::internal(format!("marshal snapshot: {e}")))?;
        let mut cmd = ControlCommand {
            operation_id: operation_id.trim().to_string(),
            node_uuid: node_uuid.to_string(),
            kind: "syncQuota".to_string(),
            payload_json: payload,
            status: CMD_PENDING.to_string(),
            ..Default::default()
        };
        self.store.enqueue_command(&mut cmd)
    }

    pub fn push_pending(&self, node_uuid: &str) -> StoreResult<()> {
        let cmds = self
            .store
            .due_commands(node_uuid, ChronoDuration::minutes(2))?;
        let mut first_err: Option<StoreError> = None;
        for cmd in cmds {
            if let Err(e) = self.push_command(&cmd) {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    pub fn push_command(&self, cmd: &ControlCommand) -> StoreResult<()> {
        let raw = command_payload_json(cmd)?;
        let payload: Value = if raw.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&raw).map_err(|e| {
                StoreError::internal(format!("unmarshal command {} payload: {e}", cmd.operation_id))
            })?
        };
        let blocked = self.metrics.entity_writes_blocked(&cmd.node_uuid);
        let queued = self.agent_hub.dispatch_v2_event(
            &cmd.node_uuid,
            v2::METHOD_NODEMGT_CONTROL,
            json!({
                "operation_id": cmd.operation_id,
                "kind": cmd.kind,
                "payload": payload,
            }),
            blocked,
        );
        if queued && self.is_agent_online(&cmd.node_uuid) {
            let _ = self.store.mark_command_sent(&cmd.operation_id);
        }
        Ok(())
    }

    pub fn ack(&self, operation_id: &str, status: &str, last_err: &str) -> StoreResult<()> {
        self.store.ack_command(operation_id, status, last_err)
    }

    pub async fn handle_result(&self, r: ControlResult) -> StoreResult<()> {
        if r.csr_pem.trim().is_empty() && !r.cert_id.trim().is_empty() {
            self.apply_file_cert_status(&r)?;
        }
        if r.operation_id.trim().is_empty() {
            if r.cert_id.trim().is_empty() {
                return Err(StoreError::invalid("operation_id"));
            }
            return Ok(());
        }
        let cmd = self.store.get_command(&r.operation_id)?;
        if !r.node_uuid.is_empty() && cmd.node_uuid != r.node_uuid {
            return Err(StoreError::forbidden(""));
        }
        if !r.csr_pem.trim().is_empty() {
            if cmd.kind != "needCSR" {
                return Err(StoreError::invalid(format!(
                    "csr not allowed for {}",
                    cmd.kind
                )));
            }
            if r.status.eq_ignore_ascii_case("failed") {
                return self.store.ack_command(&r.operation_id, &r.status, &r.error);
            }
            let res = tokio::time::timeout(
                Duration::from_secs(180),
                self.complete_cert_from_csr(&cmd, &r.csr_pem),
            )
            .await;
            match res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    let _ = self.store.ack_command(&r.operation_id, CMD_FAILED, &e.to_string());
                    return Err(e);
                }
                Err(_) => {
                    let msg = "certificate issuance timed out".to_string();
                    let _ = self.store.ack_command(&r.operation_id, CMD_FAILED, &msg);
                    return Err(StoreError::internal(msg));
                }
            }
        }
        self.store.ack_command(&r.operation_id, &r.status, &r.error)
    }

    pub fn bind_file_cert(&self, row: &mut Certificate) -> StoreResult<()> {
        if row.domain.trim().is_empty() || row.node_uuid.trim().is_empty() {
            return Err(StoreError::invalid("domain and node required"));
        }
        valid_agent_path(&row.cert_path)?;
        valid_agent_path(&row.key_path)?;
        row.source = CERT_SOURCE_FILE.to_string();
        row.cert_path = row.cert_path.trim().to_string();
        row.key_path = row.key_path.trim().to_string();
        row.chain_pem.clear();
        row.issuer.clear();
        row.fingerprint.clear();
        row.not_after = None;
        row.status = CERT_PENDING.to_string();
        row.last_error.clear();
        self.store.upsert_cert(row)?;
        self.enqueue_apply_config(&row.node_uuid)?;
        self.push_pending(&row.node_uuid)
    }

    fn apply_file_cert_status(&self, r: &ControlResult) -> StoreResult<()> {
        let mut row = self.store.get_cert(&r.cert_id)?;
        if !r.node_uuid.is_empty() && row.node_uuid != r.node_uuid {
            return Err(StoreError::forbidden(""));
        }
        if row.source != CERT_SOURCE_FILE {
            return Ok(());
        }
        if r.status.eq_ignore_ascii_case("failed") {
            row.status = CERT_FAILED.to_string();
            row.last_error = r.error.clone();
            return self.store.upsert_cert(&mut row);
        }
        if !r.fingerprint.is_empty() {
            row.fingerprint = r.fingerprint.clone();
        }
        let issuer = clip_issuer(&r.issuer);
        if !issuer.is_empty() {
            row.issuer = issuer;
        }
        if let Some(na) = r.not_after {
            row.not_after = Some(na);
        }
        if !r.fingerprint.is_empty() || r.not_after.is_some() {
            row.status = CERT_ISSUED.to_string();
            row.last_error.clear();
        }
        self.store.upsert_cert(&mut row)
    }

    async fn complete_cert_from_csr(&self, cmd: &ControlCommand, csr_pem: &str) -> StoreResult<()> {
        #[derive(Deserialize)]
        struct NeedCsrPayload {
            #[serde(default)]
            cert_id: String,
            #[serde(default)]
            domain: String,
            #[serde(default)]
            test_ca: bool,
            #[serde(default)]
            cover_wildcard: bool,
            #[serde(default)]
            dns_names: Vec<String>,
        }
        let raw_payload = command_payload_json(cmd)?;
        let payload: NeedCsrPayload = serde_json::from_str(&raw_payload)
            .map_err(|e| StoreError::internal(format!("unmarshal needCSR payload: {e}")))?;
        let mut names = payload.dns_names;
        if names.is_empty() {
            names = cert::issue_names(&payload.domain, payload.cover_wildcard);
        }
        csr_matches_task(csr_pem, &names)?;
        if payload.cert_id.is_empty() {
            return Ok(());
        }
        let mut row = self.store.get_cert(&payload.cert_id)?;
        if !cmd.node_uuid.is_empty() && row.node_uuid != cmd.node_uuid {
            return Err(StoreError::forbidden(""));
        }
        let domain = if payload.domain.is_empty() {
            row.domain.clone()
        } else {
            payload.domain
        };
        let issued_res = if payload.test_ca {
            cert::issue_local_test_ca(&domain, csr_pem)
        } else {
            let token = self.store.get_setting("cf_api_token").unwrap_or_default();
            let email = self.store.get_setting("acme_email").unwrap_or_default();
            cert::issue_acme(cert::Request {
                domain: domain.clone(),
                names,
                cover_wildcard: payload.cover_wildcard,
                email,
                directory: String::new(),
                csr_pem: csr_pem.to_string(),
                cf: cert::Cloudflare {
                    api_token: token,
                    ..Default::default()
                },
                dns_txt_override: None,
            })
            .await
        };
        match issued_res {
            Err(err_msg) => {
                row.status = CERT_FAILED.to_string();
                row.last_error = err_msg;
                self.store.upsert_cert(&mut row)
            }
            Ok(issued) => self.apply_issued_cert(&mut row, &issued, &domain),
        }
    }

    pub fn request_acme(&self, row: &mut Certificate, test_ca: bool) -> StoreResult<()> {
        if row.domain.trim().is_empty() || row.node_uuid.trim().is_empty() {
            return Err(StoreError::invalid("domain and node required"));
        }
        cert::validate_domain(&row.domain).map_err(StoreError::invalid)?;
        if !row.share_domain.trim().is_empty() {
            cert::validate_domain(&row.share_domain).map_err(StoreError::invalid)?;
        }
        if row.source == CERT_SOURCE_FILE || row.source == CERT_SOURCE_ROOT {
            return Err(StoreError::invalid("source"));
        }
        row.source = CERT_SOURCE_ACME.to_string();
        row.cert_path.clear();
        row.key_path.clear();
        self.store.upsert_cert(row)?;
        let names = cert::issue_names(&row.domain, row.cover_wildcard);
        let payload = serde_json::to_string(&json!({
            "domain": row.domain,
            "cert_id": row.id,
            "test_ca": test_ca,
            "cover_wildcard": row.cover_wildcard,
            "dns_names": names,
        }))
        .map_err(|e| StoreError::internal(e.to_string()))?;
        let mut cmd = ControlCommand {
            node_uuid: row.node_uuid.clone(),
            kind: "needCSR".to_string(),
            payload_json: payload,
            ..Default::default()
        };
        self.store.enqueue_command(&mut cmd)?;
        row.status = CERT_PENDING.to_string();
        row.last_error.clear();
        self.store.upsert_cert(row)?;
        self.push_pending(&row.node_uuid)
    }

    pub fn apply_issued_cert(
        &self,
        row: &mut Certificate,
        issued: &cert::IssueResult,
        domain: &str,
    ) -> StoreResult<()> {
        let domain = if domain.is_empty() {
            row.domain.clone()
        } else {
            domain.to_string()
        };
        row.status = CERT_ISSUED.to_string();
        row.source = CERT_SOURCE_ACME.to_string();
        row.cert_path.clear();
        row.key_path.clear();
        row.chain_pem = issued.chain_pem.clone();
        row.fingerprint = issued.fingerprint.clone();
        row.issuer = issued.issuer.clone();
        row.not_after = Some(issued.not_after);
        row.last_error.clear();
        self.store.upsert_cert(row)?;
        let payload = serde_json::to_string(&json!({
            "domain": domain,
            "cert_id": row.id,
            "chain_pem": issued.chain_pem,
        }))
        .map_err(|e| StoreError::internal(e.to_string()))?;
        let mut apply = ControlCommand {
            node_uuid: row.node_uuid.clone(),
            kind: "applyCert".to_string(),
            payload_json: payload,
            ..Default::default()
        };
        self.store.enqueue_command(&mut apply)?;
        self.push_pending(&row.node_uuid)
    }

    pub async fn issue_root_cert(
        &self,
        row: &mut RootCertificate,
        test_ca: bool,
    ) -> StoreResult<()> {
        cert::validate_domain(&row.domain).map_err(StoreError::invalid)?;
        let domain = cert::root_domain(&row.domain);
        if domain.is_empty() {
            return Err(StoreError::invalid("domain"));
        }
        cert::validate_domain(&domain).map_err(StoreError::invalid)?;
        row.domain = domain.clone();
        row.status = CERT_PENDING.to_string();
        row.last_error.clear();
        self.store.upsert_root_cert(row)?;
        let token = self.store.get_setting("cf_api_token").unwrap_or_default();
        let email = self.store.get_setting("acme_email").unwrap_or_default();
        let (key_pem, issued) = match cert::issue_root(cert::RootIssue {
            domain,
            email,
            directory: String::new(),
            cf: cert::Cloudflare {
                api_token: token,
                ..Default::default()
            },
            test_ca,
        })
        .await
        {
            Ok(pair) => pair,
            Err(e) => {
                row.status = CERT_FAILED.to_string();
                row.last_error = e.clone();
                let _ = self.store.upsert_root_cert(row);
                return Err(StoreError::internal(e));
            }
        };
        let sealed = match secretcrypt::encrypt(&key_pem) {
            Ok(s) => s,
            Err(e) => {
                row.status = CERT_FAILED.to_string();
                row.last_error = e.clone();
                let _ = self.store.upsert_root_cert(row);
                return Err(StoreError::internal(e));
            }
        };
        row.status = CERT_ISSUED.to_string();
        row.key_pem = sealed;
        row.chain_pem = issued.chain_pem;
        row.fingerprint = issued.fingerprint;
        row.issuer = issued.issuer;
        row.not_after = Some(issued.not_after);
        row.last_error.clear();
        self.store.upsert_root_cert(row)?;
        let children = self.store.list_certs_by_root(&row.id)?;
        for child in &children {
            self.push_root_to_node(row, child)?;
        }
        Ok(())
    }

    pub fn deploy_root_to_node(
        &self,
        root: &RootCertificate,
        row: &mut Certificate,
        share_domain: &str,
    ) -> StoreResult<()> {
        if root.id.trim().is_empty() {
            return Err(StoreError::invalid("root certificate required"));
        }
        if !root.status.eq_ignore_ascii_case(CERT_ISSUED) {
            return Err(StoreError::invalid("root certificate is not issued"));
        }
        let share_domain = cert::normalize_domain(share_domain);
        if share_domain.is_empty() {
            return Err(StoreError::invalid("subdomain required"));
        }
        cert::validate_domain(&share_domain).map_err(StoreError::invalid)?;
        if !cert::host_covered(&root.domain, &share_domain) {
            return Err(StoreError::invalid(format!(
                "subdomain must be {} or a name under it",
                root.domain
            )));
        }
        if row.node_uuid.trim().is_empty() {
            return Err(StoreError::invalid("node required"));
        }
        row.root_cert_id = root.id.clone();
        row.domain = root.domain.clone();
        row.share_domain = share_domain;
        row.cover_wildcard = true;
        row.source = CERT_SOURCE_ROOT.to_string();
        row.cert_path.clear();
        row.key_path.clear();
        row.chain_pem.clear();
        row.fingerprint = root.fingerprint.clone();
        row.issuer = root.issuer.clone();
        row.not_after = root.not_after;
        row.status = CERT_ISSUED.to_string();
        row.last_error.clear();
        self.store.upsert_cert(row)?;
        self.push_root_to_node(root, row)
    }

    pub fn push_root_to_node(&self, root: &RootCertificate, row: &Certificate) -> StoreResult<()> {
        let key_pem = secretcrypt::decrypt(&root.key_pem).map_err(StoreError::internal)?;
        if key_pem.trim().is_empty() || root.chain_pem.trim().is_empty() {
            return Err(StoreError::invalid("root certificate material missing"));
        }
        let payload = serde_json::to_string(&json!({
            "domain": cert::file_key(&root.domain),
            "cert_id": row.id,
            "chain_pem": root.chain_pem,
            "key_pem": key_pem,
        }))
        .map_err(|e| StoreError::internal(e.to_string()))?;
        let mut cmd = ControlCommand {
            node_uuid: row.node_uuid.clone(),
            kind: "applyCert".to_string(),
            payload_json: payload,
            ..Default::default()
        };
        self.store.enqueue_command(&mut cmd)?;
        self.push_pending(&row.node_uuid)
    }

    // -----------------------------------------------------------------------
    // Outbound probe (1:1 nodemgt/control/probe.go)
    // -----------------------------------------------------------------------

    pub fn complete_probe(
        &self,
        node_uuid: &str,
        op_id: &str,
        status: &str,
        err_msg: &str,
        latency_ms: i64,
        status_code: i32,
    ) -> (bool, StoreResult<()>) {
        let op_id = op_id.trim();
        if op_id.is_empty() {
            return (false, Ok(()));
        }
        let waiter = {
            let mut g = self.probe_waiters.lock().unwrap();
            let Some(existing) = g.get(op_id) else {
                return (false, Ok(()));
            };
            let nu = node_uuid.trim();
            if !existing.node_uuid.is_empty() && existing.node_uuid != nu {
                return (true, Err(StoreError::forbidden("")));
            }
            g.remove(op_id)
        };
        let Some(w) = waiter else {
            return (false, Ok(()));
        };
        let mut trimmed_err = err_msg.trim().to_string();
        let mut ok_status =
            status.trim().eq_ignore_ascii_case("applied") && trimmed_err.is_empty();
        if ok_status && latency_ms <= 0 && status_code <= 0 {
            ok_status = false;
            trimmed_err = "agent does not support connectivity probe".to_string();
        }
        let _ = w.tx.send(OutboundProbeResult {
            ok: ok_status,
            latency_ms,
            status_code,
            error: trimmed_err,
        });
        (true, Ok(()))
    }

    pub async fn probe_outbound(
        &self,
        node_uuid: &str,
        core: &str,
        tag: &str,
        mut timeout: Duration,
    ) -> OutboundProbeResult {
        let node_uuid = node_uuid.trim();
        let core = core.trim();
        let tag = tag.trim();
        if node_uuid.is_empty() || tag.is_empty() {
            return OutboundProbeResult {
                ok: false,
                error: "invalid outbound probe target".to_string(),
                ..Default::default()
            };
        }
        if !self.is_agent_online(node_uuid) {
            return OutboundProbeResult {
                ok: false,
                error: "node offline".to_string(),
                ..Default::default()
            };
        }
        if timeout.is_zero() {
            timeout = DEFAULT_MASTER_PROBE_TIMEOUT;
        }
        timeout = timeout.clamp(MIN_MASTER_PROBE_TIMEOUT, MAX_MASTER_PROBE_TIMEOUT);
        let agent_timeout = timeout
            .saturating_sub(Duration::from_secs(1))
            .max(MIN_MASTER_PROBE_TIMEOUT);

        let op_id = format!("probe-{}", hex::encode(random::random_bytes(12)));
        let (tx, rx) = oneshot::channel();
        {
            let mut g = self.probe_waiters.lock().unwrap();
            g.insert(
                op_id.clone(),
                ProbeWaiter {
                    node_uuid: node_uuid.to_string(),
                    tx,
                },
            );
        }
        let _guard = ProbeWaitGuard {
            waiters: &self.probe_waiters,
            op_id: op_id.clone(),
        };

        let blocked = self.metrics.entity_writes_blocked(node_uuid);
        let queued = self.agent_hub.dispatch_v2_event(
            node_uuid,
            v2::METHOD_NODEMGT_PROBE,
            json!({
                "operation_id": op_id,
                "kind": "testOutbound",
                "payload": {
                    "core": core,
                    "tag": tag,
                    "timeout_ms": agent_timeout.as_millis() as i64,
                },
            }),
            blocked,
        );
        if !queued {
            return OutboundProbeResult {
                ok: false,
                error: "node offline".to_string(),
                ..Default::default()
            };
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => OutboundProbeResult {
                ok: false,
                error: "probe cancelled".to_string(),
                ..Default::default()
            },
            Err(_) => OutboundProbeResult {
                ok: false,
                error: "probe timed out".to_string(),
                ..Default::default()
            },
        }
    }

    // -----------------------------------------------------------------------
    // Certificate auto-renewal (1:1 nodemgt/control/renew.go)
    // -----------------------------------------------------------------------

    pub async fn renew_due(&self, at: Option<DateTime<Utc>>, test_ca: bool) -> StoreResult<()> {
        let Ok(_guard) = self.renew_mu.try_lock() else {
            return Ok(());
        };
        let now = at.unwrap_or_else(Utc::now);
        let mut open_csr = self.open_need_csr()?;
        let mut errs: Vec<String> = Vec::new();

        let certs = self.store.list_certs("")?;
        for mut row in certs {
            if row.source != CERT_SOURCE_ACME && !row.source.is_empty() {
                continue;
            }
            if row.source.is_empty() && (!row.root_cert_id.is_empty() || !row.cert_path.is_empty())
            {
                continue;
            }
            if !due_for_renew(row.auto_renew, &row.status, row.not_after, row.updated_at, now) {
                continue;
            }
            if open_csr.contains(&row.id) {
                continue;
            }
            match self.request_acme(&mut row, test_ca) {
                Ok(()) => {
                    open_csr.insert(row.id);
                }
                Err(e) => errs.push(e.to_string()),
            }
        }

        match self.store.list_root_certs() {
            Ok(roots) => {
                for mut row in roots {
                    if !due_for_renew(
                        row.auto_renew,
                        &row.status,
                        row.not_after,
                        row.updated_at,
                        now,
                    ) {
                        continue;
                    }
                    if let Err(e) = self.issue_root_cert(&mut row, test_ca).await {
                        errs.push(e.to_string());
                    }
                }
            }
            Err(e) => errs.push(e.to_string()),
        }

        if errs.is_empty() {
            Ok(())
        } else {
            Err(StoreError::internal(errs.join("; ")))
        }
    }

    fn open_need_csr(&self) -> StoreResult<HashSet<String>> {
        let rows = self.store.open_need_csr_commands()?;
        let mut out = HashSet::new();
        for cmd in rows {
            let plain = secretcrypt::decrypt(&cmd.payload_json).unwrap_or(cmd.payload_json);
            if let Ok(v) = serde_json::from_str::<Value>(&plain) {
                if let Some(cid) = v.get("cert_id").and_then(Value::as_str) {
                    if !cid.is_empty() {
                        out.insert(cid.to_string());
                    }
                }
            }
        }
        Ok(out)
    }
}

pub(crate) fn enqueue_sync_quota_conn(
    conn: &rusqlite::Connection,
    node_uuid: &str,
    operation_id: &str,
) -> StoreResult<()> {
    if node_uuid.trim().is_empty() {
        return Ok(());
    }
    let snap = node_snapshot_conn(conn, node_uuid)?;
    let payload = serde_json::to_string(&snap)
        .map_err(|e| StoreError::internal(format!("marshal snapshot: {e}")))?;
    let mut cmd = ControlCommand {
        operation_id: operation_id.trim().to_string(),
        node_uuid: node_uuid.to_string(),
        kind: "syncQuota".to_string(),
        payload_json: payload,
        status: CMD_PENDING.to_string(),
        ..Default::default()
    };
    enqueue_command_conn(conn, &mut cmd)
}

fn command_payload_json(cmd: &ControlCommand) -> StoreResult<String> {
    if cmd.payload_json.is_empty() {
        return Ok(String::new());
    }
    secretcrypt::decrypt(&cmd.payload_json).map_err(|e| {
        StoreError::internal(format!("decrypt command {} payload: {e}", cmd.operation_id))
    })
}

fn valid_agent_path(p: &str) -> StoreResult<()> {
    let p = p.trim();
    if p.is_empty() {
        return Err(StoreError::invalid("cert and key paths required"));
    }
    if p.contains('\0') || p.len() > 512 {
        return Err(StoreError::invalid("path"));
    }
    Ok(())
}

fn clip_issuer(s: &str) -> String {
    let trimmed = s.trim();
    trimmed.chars().take(64).collect()
}

fn csr_matches_task(csr_pem: &str, names: &[String]) -> StoreResult<()> {
    if cert::unique_names(names).is_empty() {
        return Err(StoreError::invalid("domain"));
    }
    cert::csr_names_match(csr_pem, names).map_err(StoreError::forbidden)
}

fn due_for_renew(
    auto_renew: bool,
    status: &str,
    not_after: Option<DateTime<Utc>>,
    updated_at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> bool {
    let Some(na) = not_after else {
        return false;
    };
    if !auto_renew {
        return false;
    }
    if na >= now + ChronoDuration::days(CERT_RENEW_WINDOW_DAYS) {
        return false;
    }
    match status {
        CERT_ISSUED => true,
        CERT_FAILED => now - updated_at >= ChronoDuration::hours(CERT_RENEW_FAIL_BACKOFF_HOURS),
        CERT_PENDING => now - updated_at >= ChronoDuration::hours(CERT_RENEW_PENDING_AGE_HOURS),
        _ => false,
    }
}
