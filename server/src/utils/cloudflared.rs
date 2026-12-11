use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::watch;

use crate::database::config::{self, ConfigStore};
use crate::utils::secureconfig;

const MAX_LOG_LINES: usize = 80;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeStatus {
    pub installed: bool,
    pub running: bool,
    pub message: String,
    #[serde(rename = "errorMessage")]
    pub error_message: String,
    pub logs: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(rename = "binaryPath", skip_serializing_if = "String::is_empty")]
    pub binary_path: String,
    #[serde(rename = "tokenStored")]
    pub token_stored: bool,
    #[serde(rename = "envTokenPresent")]
    pub env_token_present: bool,
}

struct Inner {
    running: bool,
    stop_requested: bool,
    pid: Option<u32>,
    kill_tx: Option<tokio::sync::oneshot::Sender<()>>,
    done_rx: Option<watch::Receiver<bool>>,
    message: String,
    error_message: String,
    logs: Vec<String>,
}

pub struct CloudflaredManager {
    data_dir: PathBuf,
    config: Arc<ConfigStore>,
    inner: Mutex<Inner>,
}

impl CloudflaredManager {
    pub fn new(data_dir: PathBuf, config: Arc<ConfigStore>) -> Self {
        Self {
            data_dir,
            config,
            inner: Mutex::new(Inner {
                running: false,
                stop_requested: false,
                pid: None,
                kill_tx: None,
                done_rx: None,
                message: "cloudflared is not running".to_string(),
                error_message: String::new(),
                logs: Vec::new(),
            }),
        }
    }

    pub fn status(&self) -> RuntimeStatus {
        let (binary_path, installed) = resolve_binary_path(&self.data_dir);
        let token_stored = self
            .load_stored_token()
            .map(|t| !t.trim().is_empty())
            .unwrap_or(false);
        let g = self.inner.lock().unwrap();
        RuntimeStatus {
            installed,
            running: g.running,
            message: g.message.clone(),
            error_message: g.error_message.clone(),
            logs: g.logs.clone(),
            pid: g.pid,
            binary_path,
            token_stored,
            env_token_present: !cloudflare_env_token().is_empty(),
        }
    }

    pub fn save_token(&self, token: &str) -> Result<(), String> {
        let token = token.trim();
        if token.is_empty() {
            return self.config.set(config::CLOUDFLARE_TUNNEL_TOKEN_KEY, &"");
        }
        let encrypted =
            secureconfig::encrypt_with_key_path(&self.data_dir.join("secret.key"), token)?;
        self.config
            .set(config::CLOUDFLARE_TUNNEL_TOKEN_KEY, &encrypted)
    }

    pub fn remove_token(&self) -> Result<(), String> {
        if self.inner.lock().unwrap().running {
            return Err("stop cloudflared before removing the token".to_string());
        }
        self.config.set(config::CLOUDFLARE_TUNNEL_TOKEN_KEY, &"")
    }

    pub fn load_token(&self) -> Result<String, String> {
        let env_token = cloudflare_env_token();
        if !env_token.is_empty() {
            return Ok(env_token);
        }
        self.load_stored_token()
    }

    fn load_stored_token(&self) -> Result<String, String> {
        let raw = self
            .config
            .get_string_no_write(config::CLOUDFLARE_TUNNEL_TOKEN_KEY, "");
        if raw.trim().is_empty() {
            return Ok(String::new());
        }
        match secureconfig::decrypt_with_key_path(&self.data_dir.join("secret.key"), &raw) {
            Ok(plain) => Ok(plain),
            Err(_) => Ok(raw),
        }
    }

    pub fn auto_start(self: &Arc<Self>) -> Result<(), String> {
        let env_token = cloudflare_env_token();
        let token = if env_token.is_empty() {
            self.load_token()?
        } else {
            self.save_token(&env_token)?;
            env_token
        };
        if token.trim().is_empty() {
            return Ok(());
        }
        if let Err(e) = self.start(&token) {
            self.set_error(&e);
            return Err(e);
        }
        Ok(())
    }

    pub fn start(self: &Arc<Self>, explicit_token: &str) -> Result<(), String> {
        let mut g = self.inner.lock().unwrap();
        if g.running {
            return Err("cloudflared is already running".to_string());
        }
        let token = if !explicit_token.trim().is_empty() {
            explicit_token.trim().to_string()
        } else {
            self.load_token()
                .map_err(|e| format!("failed to load Cloudflare Tunnel token: {e}"))?
        };
        if token.trim().is_empty() {
            return Err("cloudflare tunnel token is not configured".to_string());
        }
        let (binary_path, installed) = resolve_binary_path(&self.data_dir);
        if !installed {
            return Err(
                "cloudflared is not installed; install it yourself or set LITE_CLOUDFLARED_BIN"
                    .to_string(),
            );
        }

        let mut cmd = Command::new(&binary_path);
        cmd.args(["tunnel", "--no-autoupdate", "run"])
            .env("TUNNEL_TOKEN", token)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd.spawn().map_err(|e| e.to_string())?;
        let pid = child.id();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let (kill_tx, kill_rx) = tokio::sync::oneshot::channel();
        let (done_tx, done_rx) = watch::channel(false);

        g.running = true;
        g.stop_requested = false;
        g.pid = pid;
        g.kill_tx = Some(kill_tx);
        g.done_rx = Some(done_rx);
        g.error_message.clear();
        g.message = "cloudflared is running".to_string();
        append_log(&mut g.logs, format!("started cloudflared (pid={})", pid.unwrap_or(0)));
        drop(g);

        if let Some(out) = stdout {
            let mgr = Arc::clone(self);
            tokio::spawn(async move {
                scan_pipe(mgr, BufReader::new(out), false).await;
            });
        }
        if let Some(err) = stderr {
            let mgr = Arc::clone(self);
            tokio::spawn(async move {
                scan_pipe(mgr, BufReader::new(err), true).await;
            });
        }

        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            wait_child(mgr, child, kill_rx, done_tx).await;
        });

        Ok(())
    }

    pub async fn stop(&self) -> Result<(), String> {
        let (kill_tx, done_rx) = {
            let mut g = self.inner.lock().unwrap();
            if !g.running {
                return Ok(());
            }
            g.stop_requested = true;
            g.message = "stopping cloudflared...".to_string();
            (g.kill_tx.take(), g.done_rx.clone())
        };
        if let Some(tx) = kill_tx {
            let _ = tx.send(());
        }
        if let Some(mut rx) = done_rx {
            let _ = tokio::time::timeout(Duration::from_secs(12), rx.wait_for(|&done| done)).await;
        }
        Ok(())
    }

    fn set_error(&self, msg: &str) {
        let mut g = self.inner.lock().unwrap();
        g.error_message = msg.to_string();
        g.message = msg.to_string();
        append_log(&mut g.logs, msg.to_string());
    }
}

async fn scan_pipe<R: tokio::io::AsyncRead + Unpin>(
    mgr: Arc<CloudflaredManager>,
    mut reader: BufReader<R>,
    is_err: bool,
) {
    let mut line = String::new();
    while let Ok(n) = reader.read_line(&mut line).await {
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_string();
        line.clear();
        if trimmed.trim().is_empty() {
            continue;
        }
        let mut g = mgr.inner.lock().unwrap();
        if is_err || looks_like_error(&trimmed) {
            g.error_message = trimmed.clone();
        }
        g.message = trimmed.clone();
        append_log(&mut g.logs, trimmed);
    }
}

async fn wait_child(
    mgr: Arc<CloudflaredManager>,
    mut child: Child,
    mut kill_rx: tokio::sync::oneshot::Receiver<()>,
    done_tx: watch::Sender<bool>,
) {
    let exit_res = tokio::select! {
        res = child.wait() => res,
        _ = &mut kill_rx => {
            #[cfg(unix)]
            {
                if let Some(pid) = child.id() {
                    let _ = std::process::Command::new("kill")
                        .args(["-TERM", &pid.to_string()])
                        .status();
                }
                match tokio::time::timeout(Duration::from_secs(10), child.wait()).await {
                    Ok(res) => res,
                    Err(_) => {
                        let _ = child.kill().await;
                        child.wait().await
                    }
                }
            }
            #[cfg(not(unix))]
            {
                let _ = child.kill().await;
                child.wait().await
            }
        }
    };

    let mut g = mgr.inner.lock().unwrap();
    match exit_res {
        Ok(status) if status.success() => {
            g.message = "cloudflared stopped".to_string();
            if !g.stop_requested {
                g.error_message.clear();
            }
            append_log(&mut g.logs, "cloudflared stopped".to_string());
        }
        Ok(status) => {
            if g.stop_requested {
                g.message = "cloudflared stopped".to_string();
                g.error_message.clear();
                append_log(&mut g.logs, "cloudflared stopped".to_string());
            } else {
                let err_txt = format!("exit status: {status}");
                g.message = "cloudflared exited unexpectedly".to_string();
                g.error_message = err_txt.clone();
                append_log(
                    &mut g.logs,
                    format!("cloudflared exited unexpectedly: {err_txt}"),
                );
            }
        }
        Err(e) => {
            if g.stop_requested {
                g.message = "cloudflared stopped".to_string();
                g.error_message.clear();
                append_log(&mut g.logs, "cloudflared stopped".to_string());
            } else {
                g.message = "cloudflared exited unexpectedly".to_string();
                g.error_message = e.to_string();
                append_log(
                    &mut g.logs,
                    format!("cloudflared exited unexpectedly: {e}"),
                );
            }
        }
    }
    g.running = false;
    g.stop_requested = false;
    g.pid = None;
    g.kill_tx = None;
    g.done_rx = None;
    drop(g);
    let _ = done_tx.send(true);
}

fn append_log(logs: &mut Vec<String>, line: String) {
    logs.push(line);
    if logs.len() > MAX_LOG_LINES {
        let drop_n = logs.len() - MAX_LOG_LINES;
        logs.drain(..drop_n);
    }
}

fn looks_like_error(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("error")
        || lower.contains("failed")
        || lower.contains("invalid")
        || lower.contains("unauthorized")
}

fn cloudflare_env_token() -> String {
    for key in ["LITE_CLOUDFLARED_TOKEN", "KOMARI_CLOUDFLARED_TOKEN"] {
        if let Ok(v) = std::env::var(key) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    String::new()
}

fn resolve_binary_path(data_dir: &std::path::Path) -> (String, bool) {
    let mut candidates: Vec<PathBuf> = Vec::new();
    for key in ["LITE_CLOUDFLARED_BIN", "KOMARI_CLOUDFLARED_BIN"] {
        if let Ok(v) = std::env::var(key) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                candidates.push(PathBuf::from(trimmed));
            }
        }
    }

    let bin_name = if cfg!(windows) {
        "cloudflared.exe"
    } else {
        "cloudflared"
    };
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            candidates.push(dir.join(bin_name));
        }
    }
    candidates.push(data_dir.join(bin_name));
    candidates.push(data_dir.join("bin").join(bin_name));
    #[cfg(not(windows))]
    {
        candidates.push(PathBuf::from("/usr/local/bin/cloudflared"));
        candidates.push(PathBuf::from("/usr/bin/cloudflared"));
    }

    for candidate in candidates {
        if let Ok(meta) = std::fs::metadata(&candidate) {
            if meta.is_file() {
                let abs = std::fs::canonicalize(&candidate).unwrap_or(candidate);
                return (abs.to_string_lossy().to_string(), true);
            }
        }
    }
    (String::new(), false)
}
