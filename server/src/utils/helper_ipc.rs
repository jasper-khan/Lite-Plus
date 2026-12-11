use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::Mutex;

use crate::utils::random;

const HELPER_REQUEST_TIMEOUT: Duration = Duration::from_secs(35);
const HELPER_STARTUP_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SubtplDocument {
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub content_type: String,
    #[serde(default)]
    pub client: String,
    #[serde(default)]
    pub template_id: String,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SubtplSelection {
    #[serde(default)]
    pub client: String,
    #[serde(default)]
    pub legacy_format: String,
}

#[derive(Debug, Serialize)]
struct HelperRequest<'a> {
    id: String,
    token: &'a str,
    method: &'a str,
    params: Value,
}

#[derive(Debug, Deserialize)]
struct HelperResponse {
    #[allow(dead_code)]
    id: String,
    ok: bool,
    #[serde(default)]
    result: Value,
    #[serde(default)]
    error: String,
}

struct HelperProcess {
    child: Child,
    /// Kept open so helper receives stdin EOF if the parent crashes.
    _stdin_keepalive: ChildStdin,
    endpoint: HelperEndpoint,
    token: String,
}

#[derive(Clone)]
enum HelperEndpoint {
    #[cfg(unix)]
    Unix(PathBuf),
    Tcp(String),
}

impl Drop for HelperProcess {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
        #[cfg(unix)]
        if let HelperEndpoint::Unix(ref p) = self.endpoint {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Stateless IPC client for the thin Go `lite-plus-helper` sidecar
/// (`js_sender.*` in S3, `subtpl.*` in S6). Spawns lazily on first call and
/// automatically recycles on process exit or parent shutdown.
pub struct HelperClient {
    bin_override: Option<PathBuf>,
    proc: Mutex<Option<HelperProcess>>,
}

impl HelperClient {
    pub fn new(bin_override: Option<PathBuf>) -> Arc<Self> {
        Arc::new(Self {
            bin_override,
            proc: Mutex::new(None),
        })
    }

    pub async fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let (endpoint, token) = self.ensure_running().await?;
        match self.send_once(&endpoint, &token, method, params.clone()).await {
            Ok(v) => Ok(v),
            Err(first_err) if is_transport_error(&first_err) => {
                // Helper may have crashed or been restarted externally; retry once on a fresh process.
                self.shutdown().await;
                let (ep2, tok2) = self.ensure_running().await?;
                self.send_once(&ep2, &tok2, method, params).await
            }
            Err(e) => Err(e),
        }
    }

    pub async fn shutdown(&self) {
        let mut guard = self.proc.lock().await;
        if let Some(mut p) = guard.take() {
            let _ = p.child.kill().await;
            let _ = p.child.wait().await;
        }
    }

    pub async fn subtpl_prepare(&self, kind: &str, content: &str) -> Result<String, String> {
        let res = self
            .call(
                "subtpl.prepare",
                serde_json::json!({
                    "kind": kind,
                    "content": content,
                }),
            )
            .await?;
        res.get("content")
            .and_then(Value::as_str)
            .map(|s| s.to_string())
            .ok_or_else(|| "missing prepared template content from helper".to_string())
    }

    pub async fn subtpl_render(&self, params: Value) -> Result<SubtplDocument, String> {
        let res = self.call("subtpl.render", params).await?;
        serde_json::from_value(res).map_err(|e| format!("decode subtpl document: {e}"))
    }

    pub async fn subtpl_detect_target(
        &self,
        target: &str,
        format: &str,
        user_agent: &str,
        fallback: &str,
        auto: bool,
    ) -> Result<SubtplSelection, String> {
        let res = self
            .call(
                "subtpl.detect_target",
                serde_json::json!({
                    "target": target,
                    "format": format,
                    "user_agent": user_agent,
                    "fallback": fallback,
                    "auto": auto,
                }),
            )
            .await?;
        serde_json::from_value(res).map_err(|e| format!("decode subtpl selection: {e}"))
    }

    async fn ensure_running(&self) -> Result<(HelperEndpoint, String), String> {
        let mut guard = self.proc.lock().await;
        if let Some(ref mut p) = *guard {
            match p.child.try_wait() {
                Ok(None) => return Ok((p.endpoint.clone(), p.token.clone())),
                Ok(Some(_)) | Err(_) => {
                    *guard = None;
                }
            }
        }
        let bin = self.resolve_binary()?;
        let token = hex::encode(random::random_bytes(32));

        #[cfg(unix)]
        let listen_arg = {
            let sock = std::env::temp_dir().join(format!(
                "lite-plus-helper-{}-{}.sock",
                std::process::id(),
                hex::encode(random::random_bytes(8))
            ));
            let _ = std::fs::remove_file(&sock);
            format!("unix:{}", sock.display())
        };
        #[cfg(not(unix))]
        let listen_arg = "tcp:127.0.0.1:0".to_string();

        let mut cmd = Command::new(&bin);
        cmd.arg("--listen")
            .arg(&listen_arg)
            .env("LITE_HELPER_TOKEN", &token)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn lite-plus-helper ({}): {e}", bin.display()))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "failed to capture helper stdin".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "failed to capture helper stdout".to_string())?;

        let mut reader = BufReader::new(stdout);
        let mut ready_line = String::new();
        let read_res =
            tokio::time::timeout(HELPER_STARTUP_TIMEOUT, reader.read_line(&mut ready_line)).await;
        let n = match read_res {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => {
                let _ = child.kill().await;
                return Err(format!("failed reading helper ready line: {e}"));
            }
            Err(_) => {
                let _ = child.kill().await;
                return Err("lite-plus-helper startup timed out".to_string());
            }
        };
        if n == 0 {
            let _ = child.kill().await;
            return Err("lite-plus-helper exited before signaling ready".to_string());
        }
        let ready: Value = serde_json::from_str(ready_line.trim())
            .map_err(|e| format!("invalid helper ready payload: {e}"))?;
        let ep_str = ready
            .get("listen")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let endpoint = parse_endpoint(ep_str)?;

        let ep_clone = endpoint.clone();
        let tok_clone = token.clone();
        *guard = Some(HelperProcess {
            child,
            _stdin_keepalive: stdin,
            endpoint,
            token,
        });
        Ok((ep_clone, tok_clone))
    }

    async fn send_once(
        &self,
        endpoint: &HelperEndpoint,
        token: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, String> {
        let req = HelperRequest {
            id: hex::encode(random::random_bytes(8)),
            token,
            method,
            params,
        };
        let mut payload =
            serde_json::to_vec(&req).map_err(|e| format!("marshal helper request: {e}"))?;
        payload.push(b'\n');

        let fut = async move {
            match endpoint {
                #[cfg(unix)]
                HelperEndpoint::Unix(path) => {
                    let stream = tokio::net::UnixStream::connect(path)
                        .await
                        .map_err(|e| format!("helper transport connect: {e}"))?;
                    exchange_ndjson(stream, &payload).await
                }
                HelperEndpoint::Tcp(addr) => {
                    let stream = tokio::net::TcpStream::connect(addr)
                        .await
                        .map_err(|e| format!("helper transport connect: {e}"))?;
                    exchange_ndjson(stream, &payload).await
                }
            }
        };

        let resp = tokio::time::timeout(HELPER_REQUEST_TIMEOUT, fut)
            .await
            .map_err(|_| format!("lite-plus-helper request {method} timed out"))??;
        if resp.ok {
            Ok(resp.result)
        } else {
            Err(if resp.error.is_empty() {
                format!("lite-plus-helper {method} failed")
            } else {
                resp.error
            })
        }
    }

    fn resolve_binary(&self) -> Result<PathBuf, String> {
        if let Some(ref p) = self.bin_override {
            if p.is_file() {
                return Ok(p.clone());
            }
        }
        if let Ok(env_path) = std::env::var("LITE_HELPER_BIN") {
            let p = PathBuf::from(env_path.trim());
            if !p.as_os_str().is_empty() && p.is_file() {
                return Ok(p);
            }
        }
        let bin_name = if cfg!(windows) {
            "lite-plus-helper.exe"
        } else {
            "lite-plus-helper"
        };
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let candidate = dir.join(bin_name);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
        for candidate in [
            Path::new(".").join(bin_name),
            Path::new("./helper").join(bin_name),
        ] {
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
        Err(format!(
            "lite-plus-helper binary not found (set LITE_HELPER_BIN or place {bin_name} next to Lite-Plus)"
        ))
    }
}

async fn exchange_ndjson<S>(mut stream: S, payload: &[u8]) -> Result<HelperResponse, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    stream
        .write_all(payload)
        .await
        .map_err(|e| format!("helper transport write: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("helper transport flush: {e}"))?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .await
        .map_err(|e| format!("helper transport read: {e}"))?;
    if n == 0 {
        return Err("helper transport eof".to_string());
    }
    serde_json::from_str(line.trim()).map_err(|e| format!("invalid helper response: {e}"))
}

fn parse_endpoint(raw: &str) -> Result<HelperEndpoint, String> {
    #[cfg(unix)]
    if let Some(path) = raw.strip_prefix("unix:") {
        if path.is_empty() {
            return Err("empty unix socket endpoint".to_string());
        }
        return Ok(HelperEndpoint::Unix(PathBuf::from(path)));
    }
    if let Some(addr) = raw.strip_prefix("tcp:") {
        if addr.is_empty() {
            return Err("empty tcp endpoint".to_string());
        }
        return Ok(HelperEndpoint::Tcp(addr.to_string()));
    }
    Err(format!("unsupported helper endpoint: {raw}"))
}

fn is_transport_error(err: &str) -> bool {
    err.starts_with("helper transport ")
}
