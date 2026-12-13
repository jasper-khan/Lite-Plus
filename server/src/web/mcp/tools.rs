use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rusqlite::params;
use serde_json::{json, Map, Value};

use crate::database::models::{Client, McpLease};
use crate::protocol::v2;
use crate::web::remote::agent_remote_allowed;

use super::operations::{
    file_request_id, finished_operation_error, operation_succeeded, output_slice,
};
use super::store::{agent_supports_mcp, lease_contains_node};
use super::{
    first_non_empty, hash_token, min_time, new_id, parse_target_uuids, request_digest,
    McpDownloadRef, McpService, DEFAULT_EXEC_TIMEOUT_SECS, ERR_AGENT_UNSUPPORTED,
    ERR_LEASE_INACTIVE, ERR_NODE_NOT_IN_LEASE, EXECUTION_LEASE_WINDOW_SECS, MODE_FULL,
    OP_CANCEL_REQUESTED,
};

const MAX_MCP_UPLOAD_CHUNK_BYTES: usize = 1 << 20;

pub fn tool_descriptors() -> Vec<Value> {
    let agent_uuid = schema("agent_uuid", "string");
    let path = schema("path", "string");
    let idem = schema("idempotency_key", "string");
    let mut list = vec![
        tool(
            "get_authorization",
            "Current MCP lease without secrets",
            json!({"type": "object", "additionalProperties": false, "properties": {}}),
        ),
        tool(
            "list_agents",
            "Authorized nodes with their IPv4 and IPv6 addresses",
            object_schema(json!({"q": schema("q", "string")}), &[]),
        ),
        tool(
            "get_agent",
            "Authorized node details with its IPv4 and IPv6 addresses",
            object_schema(json!({"agent_uuid": agent_uuid}), &["agent_uuid"]),
        ),
        tool(
            "exec",
            "Run a shell command on an authorized node",
            object_schema(
                json!({
                    "agent_uuid": agent_uuid,
                    "command": schema("command", "string"),
                    "cwd": schema("cwd", "string"),
                    "timeout_seconds": schema("timeout_seconds", "integer"),
                    "idempotency_key": idem,
                }),
                &["agent_uuid", "command", "idempotency_key"],
            ),
        ),
        tool(
            "get_operation",
            "Read an operation owned by this lease",
            object_schema(
                json!({"operation_id": schema("operation_id", "string")}),
                &["operation_id"],
            ),
        ),
        tool(
            "read_output",
            "Read operation output",
            object_schema(
                json!({
                    "operation_id": schema("operation_id", "string"),
                    "cursor": schema("cursor", "integer"),
                    "max_bytes": schema("max_bytes", "integer"),
                }),
                &["operation_id"],
            ),
        ),
        tool(
            "cancel_operation",
            "Cancel a running operation",
            object_schema(
                json!({"operation_id": schema("operation_id", "string")}),
                &["operation_id"],
            ),
        ),
        tool(
            "terminal_open",
            "Open an interactive terminal on an authorized node",
            object_schema(
                json!({
                    "agent_uuid": agent_uuid,
                    "cols": schema("cols", "integer"),
                    "rows": schema("rows", "integer"),
                    "idempotency_key": idem,
                }),
                &["agent_uuid", "idempotency_key"],
            ),
        ),
        tool(
            "terminal_write",
            "Write to an open terminal",
            object_schema(
                json!({
                    "terminal_id": schema("terminal_id", "string"),
                    "data": schema("data", "string"),
                    "encoding": schema("encoding", "string"),
                    "sequence": schema("sequence", "integer"),
                    "idempotency_key": idem,
                }),
                &["terminal_id", "data", "idempotency_key"],
            ),
        ),
        tool(
            "terminal_read",
            "Read terminal output",
            object_schema(
                json!({
                    "terminal_id": schema("terminal_id", "string"),
                    "cursor": schema("cursor", "integer"),
                    "max_bytes": schema("max_bytes", "integer"),
                    "wait_ms": schema("wait_ms", "integer"),
                }),
                &["terminal_id"],
            ),
        ),
        tool(
            "terminal_resize",
            "Resize an open terminal",
            object_schema(
                json!({
                    "terminal_id": schema("terminal_id", "string"),
                    "cols": schema("cols", "integer"),
                    "rows": schema("rows", "integer"),
                }),
                &["terminal_id", "cols", "rows"],
            ),
        ),
        tool(
            "terminal_close",
            "Close an open terminal",
            object_schema(
                json!({"terminal_id": schema("terminal_id", "string")}),
                &["terminal_id"],
            ),
        ),
        tool(
            "file_roots",
            "Home directory and filesystem roots",
            object_schema(json!({"agent_uuid": agent_uuid}), &["agent_uuid"]),
        ),
        tool(
            "file_list",
            "List a directory",
            object_schema(
                json!({
                    "agent_uuid": agent_uuid,
                    "path": path,
                    "cursor": schema("cursor", "integer"),
                    "limit": schema("limit", "integer"),
                }),
                &["agent_uuid", "path"],
            ),
        ),
        tool(
            "file_stat",
            "Stat a path",
            object_schema(
                json!({"agent_uuid": agent_uuid, "path": path}),
                &["agent_uuid", "path"],
            ),
        ),
        tool(
            "file_read",
            "Read a small file",
            object_schema(
                json!({
                    "agent_uuid": agent_uuid,
                    "path": path,
                    "offset": schema("offset", "integer"),
                    "max_bytes": schema("max_bytes", "integer"),
                    "encoding": schema("encoding", "string"),
                }),
                &["agent_uuid", "path"],
            ),
        ),
        tool(
            "file_write",
            "Write a small file",
            object_schema(
                json!({
                    "agent_uuid": agent_uuid,
                    "path": path,
                    "content": schema("content", "string"),
                    "encoding": schema("encoding", "string"),
                    "overwrite": schema("overwrite", "boolean"),
                    "idempotency_key": idem,
                }),
                &["agent_uuid", "path", "content", "idempotency_key"],
            ),
        ),
        tool(
            "file_mkdir",
            "Create a directory",
            object_schema(
                json!({
                    "agent_uuid": agent_uuid,
                    "path": path,
                    "recursive": schema("recursive", "boolean"),
                    "idempotency_key": idem,
                }),
                &["agent_uuid", "path", "idempotency_key"],
            ),
        ),
        tool(
            "file_move",
            "Move or rename a path",
            object_schema(
                json!({
                    "agent_uuid": agent_uuid,
                    "source": schema("source", "string"),
                    "destination": schema("destination", "string"),
                    "overwrite": schema("overwrite", "boolean"),
                    "idempotency_key": idem,
                }),
                &["agent_uuid", "source", "destination", "idempotency_key"],
            ),
        ),
        tool(
            "file_copy",
            "Copy a path",
            object_schema(
                json!({
                    "agent_uuid": agent_uuid,
                    "source": schema("source", "string"),
                    "destination": schema("destination", "string"),
                    "overwrite": schema("overwrite", "boolean"),
                    "idempotency_key": idem,
                }),
                &["agent_uuid", "source", "destination", "idempotency_key"],
            ),
        ),
        tool(
            "file_delete",
            "Delete a path",
            object_schema(
                json!({
                    "agent_uuid": agent_uuid,
                    "path": path,
                    "recursive": schema("recursive", "boolean"),
                    "idempotency_key": idem,
                }),
                &["agent_uuid", "path", "recursive", "idempotency_key"],
            ),
        ),
        tool(
            "file_upload_begin",
            "Begin a chunked upload",
            object_schema(
                json!({
                    "agent_uuid": agent_uuid,
                    "path": path,
                    "size": schema("size", "integer"),
                    "overwrite": schema("overwrite", "boolean"),
                    "idempotency_key": idem,
                }),
                &["agent_uuid", "path", "size", "idempotency_key"],
            ),
        ),
        tool(
            "file_upload_chunk",
            "Upload one base64 chunk, at most 1 MiB decoded. Later offsets may be sent before earlier ones.",
            object_schema(
                json!({
                    "agent_uuid": agent_uuid,
                    "upload_id": schema("upload_id", "string"),
                    "data": schema("data", "string"),
                    "offset": schema("offset", "integer"),
                    "chunk_index": schema("chunk_index", "integer"),
                    "sha256": schema("sha256", "string"),
                }),
                &["agent_uuid", "upload_id", "data", "offset"],
            ),
        ),
        tool(
            "file_upload_finish",
            "Finish a chunked upload",
            object_schema(
                json!({
                    "agent_uuid": agent_uuid,
                    "upload_id": schema("upload_id", "string"),
                }),
                &["agent_uuid", "upload_id"],
            ),
        ),
        tool(
            "file_upload_cancel",
            "Cancel a chunked upload",
            object_schema(
                json!({
                    "agent_uuid": agent_uuid,
                    "upload_id": schema("upload_id", "string"),
                }),
                &["agent_uuid", "upload_id"],
            ),
        ),
        tool(
            "file_download_begin",
            "Begin a chunked download",
            object_schema(
                json!({"agent_uuid": agent_uuid, "path": path}),
                &["agent_uuid", "path"],
            ),
        ),
        tool(
            "file_download_read",
            "Read a download chunk of at most 1 MiB",
            object_schema(
                json!({
                    "download_id": schema("download_id", "string"),
                    "offset": schema("offset", "integer"),
                    "max_bytes": schema("max_bytes", "integer"),
                }),
                &["download_id"],
            ),
        ),
        tool(
            "file_download_close",
            "Close a download",
            object_schema(
                json!({"download_id": schema("download_id", "string")}),
                &["download_id"],
            ),
        ),
    ];
    list.extend(super::nodemgt_tools::nodemgt_tool_descriptors());
    list
}

fn tool(name: &str, description: &str, input_schema: Value) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": input_schema,
    })
}

fn object_schema(properties: Value, required: &[&str]) -> Value {
    let mut obj = Map::new();
    obj.insert("type".to_string(), json!("object"));
    obj.insert("additionalProperties".to_string(), json!(false));
    obj.insert("properties".to_string(), properties);
    if !required.is_empty() {
        obj.insert("required".to_string(), json!(required));
    }
    Value::Object(obj)
}

fn schema(description: &str, kind: &str) -> Value {
    json!({
        "type": kind,
        "description": description,
    })
}

impl McpService {
    #[allow(dead_code)]
    pub(crate) async fn call_tool(
        &self,
        lease: &McpLease,
        name: &str,
        args: Map<String, Value>,
    ) -> Result<Value, String> {
        self.call_tool_with_ip(lease, name, args, "").await
    }

    pub(crate) async fn call_tool_with_ip(
        &self,
        lease: &McpLease,
        name: &str,
        mut args: Map<String, Value>,
        client_ip: &str,
    ) -> Result<Value, String> {
        let now = Utc::now();
        let live = self.load_live_lease(&lease.id, now)?;
        if super::nodemgt_tools::is_nodemgt_tool(name) {
            return self.call_nodemgt_tool(&live, name, &args, client_ip).await;
        }
        match name {
            "get_authorization" => Ok(authorization_payload(&live, now)),
            "list_agents" => self.list_authorized_agents(&live, &string_arg(&args, "q")),
            "get_agent" => self.get_authorized_agent(&live, &string_arg(&args, "agent_uuid")),
            "exec" => self.exec_tool(&live, &args, now),
            "get_operation" => self.get_operation_tool(&live, &string_arg(&args, "operation_id")),
            "read_output" => self.read_output_tool(&live, &args),
            "cancel_operation" => {
                self.cancel_operation_tool(&live, &string_arg(&args, "operation_id"))
            }
            "terminal_open" => self.terminal_open_tool(&live, &args, now).await,
            "terminal_write" => self.terminal_write_tool(&live, &args).await,
            "terminal_read" => self.terminal_read_tool(&live, &args),
            "terminal_resize" => self.terminal_resize_tool(&live, &args),
            "terminal_close" => self.terminal_close_tool(&live, &string_arg(&args, "terminal_id")),
            "file_roots" => self.file_tool(&live, "file.roots", &args, now, false).await,
            "file_list" => self.file_tool(&live, "file.list", &args, now, false).await,
            "file_stat" => self.file_tool(&live, "file.stat", &args, now, false).await,
            "file_read" => self.file_tool(&live, "file.read", &args, now, false).await,
            "file_write" => self.file_tool(&live, "file.write", &args, now, true).await,
            "file_mkdir" => self.file_tool(&live, "file.mkdir", &args, now, true).await,
            "file_move" => self.file_tool(&live, "file.rename", &args, now, true).await,
            "file_copy" => self.file_tool(&live, "file.copy", &args, now, true).await,
            "file_delete" => self.file_tool(&live, "file.delete", &args, now, true).await,
            "file_upload_begin" => {
                self.file_tool(&live, "file.upload.start", &args, now, true)
                    .await
            }
            "file_upload_chunk" => {
                self.file_tool(&live, "file.upload.chunk", &args, now, true)
                    .await
            }
            "file_upload_finish" => {
                self.file_tool(&live, "file.upload.finish", &args, now, true)
                    .await
            }
            "file_upload_cancel" => {
                self.file_tool(&live, "file.upload.cancel", &args, now, true)
                    .await
            }
            "file_download_begin" => self.file_download_begin_tool(&live, &mut args, now).await,
            "file_download_read" => {
                self.file_download_follow_tool(&live, "file.download.read", &mut args, now, false)
                    .await
            }
            "file_download_close" => {
                self.file_download_follow_tool(&live, "file.download.close", &mut args, now, true)
                    .await
            }
            _ => Err("unknown tool".to_string()),
        }
    }

    fn list_authorized_agents(&self, lease: &McpLease, query: &str) -> Result<Value, String> {
        let nodes = if lease.all_nodes {
            self.clients.get_all_client_basic_info()?
        } else {
            self.clients
                .get_client_basic_info_by_uuids(&parse_target_uuids(&lease.target_uuids))?
        };
        let mut out = Vec::with_capacity(nodes.len());
        for node in nodes {
            if lease.all_nodes
                && (agent_remote_allowed(&node).is_err() || !agent_supports_mcp(&node))
            {
                continue;
            }
            if !agent_matches_query(&node, query) {
                continue;
            }
            out.push(self.agent_summary(&node));
        }
        Ok(json!({ "agents": out }))
    }

    fn get_authorized_agent(&self, lease: &McpLease, uuid: &str) -> Result<Value, String> {
        let node = self.require_authorized_node(lease, uuid)?;
        Ok(self.agent_summary(&node))
    }

    fn agent_summary(&self, node: &Client) -> Value {
        json!({
            "uuid": node.uuid,
            "name": node.name,
            "os": node.os,
            "arch": node.arch,
            "ipv4": node.ipv4,
            "ipv6": node.ipv6,
            "online": self.agent_hub.is_present(&node.uuid),
            "mcp_full": node.mcp_full,
            "mcp_full_version": node.mcp_full_version,
            "remote_enabled": node.remote_control_enabled,
        })
    }

    pub(crate) fn require_authorized_node(&self, lease: &McpLease, uuid: &str) -> Result<Client, String> {
        let uuid = uuid.trim();
        if uuid.is_empty() {
            return Err("agent_uuid is required".to_string());
        }
        if !lease_contains_node(lease, uuid) {
            return Err(ERR_NODE_NOT_IN_LEASE.to_string());
        }
        let node = self
            .clients
            .get_client_by_uuid(uuid)?
            .ok_or_else(|| "node not found".to_string())?;
        agent_remote_allowed(&node).map_err(str::to_string)?;
        if !agent_supports_mcp(&node) {
            return Err(ERR_AGENT_UNSUPPORTED.to_string());
        }
        Ok(node)
    }

    fn exec_tool(
        &self,
        lease: &McpLease,
        args: &Map<String, Value>,
        now: DateTime<Utc>,
    ) -> Result<Value, String> {
        let node = self.require_authorized_node(lease, &string_arg(args, "agent_uuid"))?;
        let command = string_arg(args, "command");
        if command.is_empty() {
            return Err("command is required".to_string());
        }
        let idem = string_arg(args, "idempotency_key");
        if idem.is_empty() {
            return Err("idempotency_key is required".to_string());
        }
        if command.len() > (64 << 10) {
            return Err("command is too long".to_string());
        }
        let timeout_secs = duration_secs_arg(args, "timeout_seconds", DEFAULT_EXEC_TIMEOUT_SECS);
        let mut deadline = ChronoDuration::try_seconds(timeout_secs)
            .and_then(|d| now.checked_add_signed(d))
            .unwrap_or(lease.expires_at);
        if deadline > lease.expires_at {
            deadline = lease.expires_at;
        }
        if deadline <= now {
            return Err(ERR_LEASE_INACTIVE.to_string());
        }
        let cwd = string_arg(args, "cwd");
        let digest = request_digest(&json!({
            "agent_uuid": node.uuid,
            "command": command,
            "cwd": cwd,
            "timeout": timeout_secs,
        }));
        let (op, reused) =
            self.create_operation(lease, &node.uuid, "exec", &idem, &digest, deadline)?;
        if !reused {
            let exec_lease = min_time(&[
                deadline,
                lease.expires_at,
                now + ChronoDuration::seconds(EXECUTION_LEASE_WINDOW_SECS),
            ])
            .unwrap_or(deadline);
            let params = v2::McpExecParams {
                task_id: op.id.clone(),
                lease_id: lease.id.clone(),
                operation_id: op.id.clone(),
                agent_uuid: node.uuid.clone(),
                mode: MODE_FULL.to_string(),
                command,
                cwd,
                expires_at: lease.expires_at,
                operation_deadline: deadline,
                execution_lease_deadline: exec_lease,
                request_digest: digest,
            };
            if !self.dispatch_mcp_exec(&node.uuid, params) {
                self.expire_operation(&op.id, "the command could not be delivered");
                return Err("the command could not be delivered".to_string());
            }
            self.mark_operation_running(&op.id);
        }
        Ok(json!({
            "operation_id": op.id,
            "status": op.state,
            "deadline": op.deadline.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "next_action": "get_operation",
        }))
    }

    fn get_operation_tool(&self, lease: &McpLease, operation_id: &str) -> Result<Value, String> {
        let op = self.load_operation(&lease.id, operation_id)?;
        Ok(json!({
            "operation_id": op.id,
            "agent_uuid": op.agent_uuid,
            "tool_name": op.tool_name,
            "status": op.state,
            "exit_code": op.exit_code,
            "truncated": op.truncated,
            "deadline": op.deadline.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "started_at": format_time_opt(op.started_at),
            "finished_at": format_time_opt(op.finished_at),
        }))
    }

    fn read_output_tool(&self, lease: &McpLease, args: &Map<String, Value>) -> Result<Value, String> {
        let op = self.load_operation(&lease.id, &string_arg(args, "operation_id"))?;
        let (chunk, next, truncated) = output_slice(
            &op.output,
            int_arg(args, "cursor"),
            int_arg(args, "max_bytes"),
        );
        Ok(json!({
            "operation_id": op.id,
            "stdout": chunk,
            "cursor": next,
            "truncated": truncated || op.truncated,
            "done": op.finished_at.is_some(),
            "status": op.state,
        }))
    }

    fn cancel_operation_tool(&self, lease: &McpLease, operation_id: &str) -> Result<Value, String> {
        let op = self.load_operation(&lease.id, operation_id)?;
        let now = Utc::now();
        let _ = self.db.with_conn(|conn| {
            conn.execute(
                "UPDATE mcp_operations SET state = ?1 WHERE id = ?2",
                params![OP_CANCEL_REQUESTED, op.id],
            )?;
            Ok(())
        });
        let blocked = self.metrics.entity_writes_blocked(&op.agent_uuid);
        self.agent_hub.dispatch_v2_event(
            &op.agent_uuid,
            v2::METHOD_AGENT_MCP_CANCEL,
            serde_json::to_value(v2::McpCancelParams {
                operation_id: op.id.clone(),
                lease_id: lease.id.clone(),
            })
            .unwrap_or(Value::Null),
            blocked,
        );
        Ok(json!({
            "operation_id": op.id,
            "status": OP_CANCEL_REQUESTED,
            "accepted_at": now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        }))
    }

    async fn terminal_open_tool(
        &self,
        lease: &McpLease,
        args: &Map<String, Value>,
        now: DateTime<Utc>,
    ) -> Result<Value, String> {
        let node = self.require_authorized_node(lease, &string_arg(args, "agent_uuid"))?;
        let idem = string_arg(args, "idempotency_key");
        if idem.is_empty() {
            return Err("idempotency_key is required".to_string());
        }
        let mut cols = int_arg(args, "cols") as i32;
        let mut rows = int_arg(args, "rows") as i32;
        if cols <= 0 {
            cols = 80;
        }
        if rows <= 0 {
            rows = 24;
        }
        let digest = request_digest(&json!({
            "agent_uuid": node.uuid,
            "cols": cols,
            "rows": rows,
        }));
        let (mut op, reused) = self.create_operation(
            lease,
            &node.uuid,
            "terminal.open",
            &idem,
            &digest,
            lease.expires_at,
        )?;
        if reused {
            let (resolved, retry) = self.resolve_idempotent_reuse(lease, op, true).await?;
            op = resolved;
            if !retry {
                if !operation_succeeded(&op) && op.finished_at.is_some() {
                    return Err(finished_operation_error(&op));
                }
                return Ok(json!({
                    "terminal_id": op.output.trim(),
                    "status": op.state,
                    "operation_id": op.id,
                    "expires_at": lease.expires_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                    "issued_at": now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                }));
            }
        }
        let session_id = match self.remote_sessions.start_mcp_terminal(
            &node.uuid,
            &lease.owner_user_uuid,
            &lease.owner_login_session_hash,
            &lease.id,
            lease.expires_at,
            cols,
            rows,
        ) {
            Ok(id) => id,
            Err(err) => {
                self.fail_operation(&op.id, &err);
                return Err(err);
            }
        };
        self.complete_operation(
            &op.id,
            &node.uuid,
            &v2::TaskResultParams {
                task_id: op.id.clone(),
                result: session_id.clone(),
                exit_code: 0,
                finished_at: Utc::now(),
                status: String::new(),
            },
        );
        Ok(json!({
            "terminal_id": session_id,
            "status": "accepted",
            "operation_id": op.id,
            "expires_at": lease.expires_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "issued_at": now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        }))
    }

    async fn terminal_write_tool(
        &self,
        lease: &McpLease,
        args: &Map<String, Value>,
    ) -> Result<Value, String> {
        let id = string_arg(args, "terminal_id");
        let uuid = self
            .remote_sessions
            .mcp_terminal_agent_uuid(&id, &lease.id)?;
        let idem = string_arg(args, "idempotency_key");
        if idem.is_empty() {
            return Err("idempotency_key is required".to_string());
        }
        let raw_data = raw_string_arg(args, "data");
        let encoding = string_arg(args, "encoding");
        let data = decode_tool_bytes(&raw_data, &encoding)?;
        let digest = request_digest(&json!({
            "terminal_id": id,
            "data": raw_data,
            "encoding": encoding,
            "sequence": int_arg(args, "sequence"),
        }));
        let (mut op, reused) = self.remember_idempotent_operation(
            lease,
            &uuid,
            "terminal.write",
            &idem,
            &digest,
            lease.expires_at,
        )?;
        if reused {
            let (resolved, retry) = self.resolve_idempotent_reuse(lease, op, false).await?;
            op = resolved;
            if !retry {
                if operation_succeeded(&op) {
                    return Ok(json!({
                        "terminal_id": id,
                        "accepted": true,
                        "operation_id": op.id,
                    }));
                }
                if op.finished_at.is_none() {
                    return Ok(json!({
                        "terminal_id": id,
                        "accepted": false,
                        "status": op.state,
                        "operation_id": op.id,
                    }));
                }
                return Err(finished_operation_error(&op));
            }
        }
        if let Err(err) = self.remote_sessions.write_mcp_terminal(&id, data) {
            self.fail_operation(&op.id, &err);
            return Err(err);
        }
        self.complete_operation(
            &op.id,
            &uuid,
            &v2::TaskResultParams {
                task_id: op.id.clone(),
                result: "accepted".to_string(),
                exit_code: 0,
                finished_at: Utc::now(),
                status: String::new(),
            },
        );
        Ok(json!({
            "terminal_id": id,
            "accepted": true,
            "operation_id": op.id,
        }))
    }

    fn terminal_read_tool(
        &self,
        lease: &McpLease,
        args: &Map<String, Value>,
    ) -> Result<Value, String> {
        let id = string_arg(args, "terminal_id");
        self.remote_sessions.ensure_mcp_terminal(&id, &lease.id)?;
        let (chunk, next, closed) = self.remote_sessions.read_mcp_terminal(
            &id,
            int_arg(args, "cursor"),
            int_arg(args, "max_bytes"),
        );
        Ok(json!({
            "terminal_id": id,
            "data": STANDARD.encode(&chunk),
            "encoding": "base64",
            "cursor": next,
            "closed": closed,
            "ready": self.remote_sessions.mcp_terminal_ready(&id),
        }))
    }

    fn terminal_resize_tool(
        &self,
        lease: &McpLease,
        args: &Map<String, Value>,
    ) -> Result<Value, String> {
        let id = string_arg(args, "terminal_id");
        self.remote_sessions.ensure_mcp_terminal(&id, &lease.id)?;
        self.remote_sessions.resize_mcp_terminal(
            &id,
            int_arg(args, "cols") as i32,
            int_arg(args, "rows") as i32,
        )?;
        Ok(json!({
            "terminal_id": id,
            "accepted": true,
        }))
    }

    fn terminal_close_tool(&self, lease: &McpLease, id: &str) -> Result<Value, String> {
        self.remote_sessions.ensure_mcp_terminal(id, &lease.id)?;
        self.remote_sessions.close_mcp_terminal(id);
        Ok(json!({
            "terminal_id": id,
            "closed": true,
        }))
    }

    async fn file_tool(
        &self,
        lease: &McpLease,
        file_type: &str,
        args: &Map<String, Value>,
        now: DateTime<Utc>,
        mutating: bool,
    ) -> Result<Value, String> {
        let node = self.require_authorized_node(lease, &string_arg(args, "agent_uuid"))?;
        let mut deadline = now + ChronoDuration::seconds(45);
        if deadline > lease.expires_at {
            deadline = lease.expires_at;
        }

        let mut idem = string_arg(args, "idempotency_key");
        if mutating && idem.is_empty() {
            if file_type == "file.upload.chunk" {
                if !args.contains_key("offset") && !args.contains_key("chunk_index") {
                    return Err("offset is required".to_string());
                }
                idem = format!(
                    "{file_type}:{}:{}:{}",
                    string_arg(args, "upload_id"),
                    int_arg(args, "offset"),
                    int_arg(args, "chunk_index")
                );
            } else if file_type == "file.upload.finish" || file_type == "file.upload.cancel" {
                let raw_combo = format!(
                    "{}{}",
                    raw_string_arg(args, "data"),
                    string_arg(args, "sha256")
                );
                idem = format!(
                    "{file_type}:{}:{}",
                    string_arg(args, "upload_id"),
                    hash_token(&raw_combo)
                );
            } else if file_type == "file.download.close" {
                idem = format!("{file_type}:{}", string_arg(args, "download_id"));
            } else {
                return Err("idempotency_key is required".to_string());
            }
        }
        if file_type == "file.upload.chunk" {
            validate_mcp_upload_chunk(&raw_string_arg(args, "data"))?;
        }

        let path_val = string_arg(args, "path");
        let source_val = string_arg(args, "source");
        let mut request = json!({
            "type": file_type,
            "id": "pending",
            "path": first_non_empty(&[&path_val, &source_val]),
            "destination": string_arg(args, "destination"),
            "upload_id": string_arg(args, "upload_id"),
            "download_id": string_arg(args, "download_id"),
            "data": raw_string_arg(args, "data"),
            "sha256": string_arg(args, "sha256"),
            "content": raw_string_arg(args, "content"),
            "encoding": string_arg(args, "encoding"),
            "overwrite": bool_arg_named(args, "overwrite"),
            "recursive": bool_arg_named(args, "recursive"),
            "offset": int_arg(args, "offset") + int_arg(args, "cursor"),
            "limit": int_arg(args, "limit"),
            "max_bytes": int_arg(args, "max_bytes"),
            "size": int_arg(args, "size"),
        });
        let digest = request_digest(&request);
        let (op, reused) =
            self.create_operation(lease, &node.uuid, file_type, &idem, &digest, deadline)?;
        let updated = if !reused {
            let wait_rx = self.subscribe_operation(&op.id);
            if let Some(obj) = request.as_object_mut() {
                obj.insert("id".to_string(), json!(file_request_id(&op.id)));
            }
            let exec_lease = min_time(&[
                deadline,
                lease.expires_at,
                now + ChronoDuration::seconds(EXECUTION_LEASE_WINDOW_SECS),
            ])
            .unwrap_or(deadline);
            let params = v2::McpFileParams {
                task_id: op.id.clone(),
                lease_id: lease.id.clone(),
                operation_id: op.id.clone(),
                request,
                expires_at: lease.expires_at,
                operation_deadline: deadline,
                execution_lease_deadline: exec_lease,
            };
            if !self.dispatch_mcp_file(&node.uuid, params) {
                self.expire_operation(&op.id, "the file request could not be delivered");
                return Err("the file request could not be delivered".to_string());
            }
            self.mark_operation_running(&op.id);
            if let Some(mut rx) = wait_rx {
                if !*rx.borrow() {
                    let _ = tokio::time::timeout(Duration::from_secs(25), rx.changed()).await;
                }
            }
            self.load_operation(&lease.id, &op.id)?
        } else {
            self.wait_if_unfinished(&lease.id, op).await
        };
        let mut out = Map::new();
        out.insert("operation_id".to_string(), json!(updated.id));
        out.insert("status".to_string(), json!(updated.state));
        out.insert("exit_code".to_string(), json!(updated.exit_code));
        if !updated.output.is_empty() {
            match serde_json::from_str::<Value>(&updated.output) {
                Ok(parsed) => {
                    out.insert("result".to_string(), parsed);
                }
                Err(_) => {
                    out.insert("result".to_string(), json!(updated.output));
                }
            }
        }
        Ok(Value::Object(out))
    }

    async fn file_download_begin_tool(
        &self,
        lease: &McpLease,
        args: &mut Map<String, Value>,
        now: DateTime<Utc>,
    ) -> Result<Value, String> {
        let id = new_id("dl_");
        args.insert("download_id".to_string(), json!(id));
        let result = self
            .file_tool(lease, "file.download.begin", args, now, false)
            .await?;
        let agent_uuid = string_arg(args, "agent_uuid");
        self.remember_download(&lease.id, &agent_uuid, &id, lease.expires_at);
        Ok(result)
    }

    async fn file_download_follow_tool(
        &self,
        lease: &McpLease,
        file_type: &str,
        args: &mut Map<String, Value>,
        now: DateTime<Utc>,
        mutating: bool,
    ) -> Result<Value, String> {
        let id = string_arg(args, "download_id");
        let dl_ref = self.lookup_download(&lease.id, &id)?;
        args.insert("agent_uuid".to_string(), json!(dl_ref.agent_uuid));
        let result = self.file_tool(lease, file_type, args, now, mutating).await;
        if result.is_ok() && file_type == "file.download.close" {
            self.forget_download(&lease.id, &id);
        }
        result
    }

    fn remember_download(
        &self,
        lease_id: &str,
        agent_uuid: &str,
        download_id: &str,
        expires_at: DateTime<Utc>,
    ) {
        let lease_id = lease_id.trim();
        let download_id = download_id.trim();
        let agent_uuid = agent_uuid.trim();
        if lease_id.is_empty() || download_id.is_empty() || agent_uuid.is_empty() {
            return;
        }
        self.downloads.lock().unwrap().insert(
            download_key(lease_id, download_id),
            McpDownloadRef {
                lease_id: lease_id.to_string(),
                agent_uuid: agent_uuid.to_string(),
                expires_at,
            },
        );
    }

    fn lookup_download(&self, lease_id: &str, download_id: &str) -> Result<McpDownloadRef, String> {
        let dl = self
            .downloads
            .lock()
            .unwrap()
            .get(&download_key(lease_id, download_id))
            .cloned();
        let Some(ref_val) = dl else {
            return Err("download session not found".to_string());
        };
        if ref_val.agent_uuid.is_empty() || Utc::now() > ref_val.expires_at {
            return Err("download session not found".to_string());
        }
        Ok(ref_val)
    }

    fn forget_download(&self, lease_id: &str, download_id: &str) {
        self.downloads
            .lock()
            .unwrap()
            .remove(&download_key(lease_id, download_id));
    }
}

fn authorization_payload(lease: &McpLease, now: DateTime<Utc>) -> Value {
    let remaining = (lease.expires_at - now).num_seconds().max(0);
    json!({
        "lease_id": lease.id,
        "mode": lease.mode,
        "long_term": lease.long_term,
        "expires_at": lease.expires_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "remaining_seconds": remaining,
        "target_uuids": parse_target_uuids(&lease.target_uuids),
        "all_nodes": lease.all_nodes,
        "max_concurrency": lease.max_concurrency,
        "note": lease.note,
        "client_id": lease.oauth_client_id,
    })
}

fn agent_matches_query(node: &Client, query: &str) -> bool {
    let query = query.trim().to_ascii_lowercase();
    if query.is_empty() {
        return true;
    }
    let searchable = format!(
        "{} {} {} {} {}",
        node.name, node.uuid, node.os, node.ipv4, node.ipv6
    );
    searchable.to_ascii_lowercase().contains(&query)
}

fn download_key(lease_id: &str, download_id: &str) -> String {
    format!("{lease_id}\n{download_id}")
}

fn raw_string_arg(args: &Map<String, Value>, key: &str) -> String {
    args.get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn string_arg(args: &Map<String, Value>, key: &str) -> String {
    raw_string_arg(args, key).trim().to_string()
}

fn int_arg(args: &Map<String, Value>, key: &str) -> i64 {
    match args.get(key) {
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f as i64))
            .unwrap_or(0),
        _ => 0,
    }
}

fn bool_arg_named(args: &Map<String, Value>, key: &str) -> bool {
    args.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn duration_secs_arg(args: &Map<String, Value>, key: &str, fallback: i64) -> i64 {
    let secs = int_arg(args, key);
    if secs <= 0 {
        fallback
    } else {
        secs
    }
}

fn validate_mcp_upload_chunk(data: &str) -> Result<(), String> {
    let decoded = STANDARD
        .decode(data.trim())
        .map_err(|_| "invalid upload chunk".to_string())?;
    if decoded.is_empty() {
        return Err("upload chunk is empty".to_string());
    }
    if decoded.len() > MAX_MCP_UPLOAD_CHUNK_BYTES {
        return Err("upload chunk is too large".to_string());
    }
    Ok(())
}

fn decode_tool_bytes(data: &str, encoding: &str) -> Result<Vec<u8>, String> {
    if encoding.trim().eq_ignore_ascii_case("base64") {
        return STANDARD
            .decode(data.trim())
            .map_err(|_| "invalid base64 data".to_string());
    }
    Ok(data.as_bytes().to_vec())
}

fn format_time_opt(value: Option<DateTime<Utc>>) -> Value {
    match value {
        Some(dt) if dt != DateTime::UNIX_EPOCH => {
            json!(dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        }
        _ => Value::Null,
    }
}
