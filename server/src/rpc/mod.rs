use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::database::models::User;

pub const RPC_VERSION: &str = "2.0";

// JSON-RPC 2.0 standard error codes
pub const PARSE_ERROR: i32 = -32700;
pub const INVALID_REQUEST: i32 = -32600;
pub const METHOD_NOT_FOUND: i32 = -32601;
pub const INVALID_PARAMS: i32 = -32602;
pub const INTERNAL_ERROR: i32 = -32603;

// Lite-Plus / Komari extended error codes
pub const NOT_FOUND: i32 = -32044;
pub const ALREADY_EXISTS: i32 = -32045;
pub const PERMISSION_DENIED: i32 = -32041;
pub const UNAUTHENTICATED: i32 = -32040;
pub const CANCELLED: i32 = -32010;
pub const DEADLINE_EXCEEDED: i32 = -32011;
pub const ABORTED: i32 = -32021;
pub const OUT_OF_RANGE: i32 = -32022;
pub const UNIMPLEMENTED: i32 = -32050;
pub const UNAVAILABLE: i32 = -32051;
pub const DATA_LOSS: i32 = -32052;

pub const ROLE_GUEST: &str = "guest";
pub const ROLE_CLIENT: &str = "client";
pub const ROLE_ADMIN: &str = "admin";
pub const DEFAULT_NAMESPACE: &str = "common";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl JsonRpcError {
    pub fn new(code: i32, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            code,
            message: message.into(),
            data,
        }
    }

    pub fn into_response(self, id: Option<Value>) -> JsonRpcResponse {
        JsonRpcResponse {
            jsonrpc: RPC_VERSION.to_string(),
            id,
            result: None,
            error: Some(self),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    #[serde(default)]
    pub jsonrpc: String,
    #[serde(default)]
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
}

impl JsonRpcRequest {
    pub fn has_id(&self) -> bool {
        self.id.is_some()
    }

    pub fn validate(&self) -> Result<(), JsonRpcError> {
        if self.jsonrpc != RPC_VERSION {
            return Err(JsonRpcError::new(
                INVALID_REQUEST,
                "invalid jsonrpc version",
                None,
            ));
        }
        if self.method.trim().is_empty() {
            return Err(JsonRpcError::new(INVALID_REQUEST, "method required", None));
        }
        Ok(())
    }

    pub fn get_param_str(&self, name: &str) -> Option<String> {
        let map = self.params.as_ref()?.as_object()?;
        let v = map.get(name)?;
        value_as_param_str(v)
    }

    /// Reads a parameter by object key, or positionally from an array (`params[pos]`)
    /// or single scalar (`pos == 0`), matching Go `pkg/rpc/request.go:BindParams`.
    pub fn get_param_or_pos(&self, name: &str, pos: usize) -> Option<&Value> {
        let p = self.params.as_ref()?;
        match p {
            Value::Object(map) => map.get(name),
            Value::Array(arr) => arr.get(pos),
            Value::Null => None,
            scalar => (pos == 0).then_some(scalar),
        }
    }

    pub fn get_param_str_or_pos(&self, name: &str, pos: usize) -> Option<String> {
        self.get_param_or_pos(name, pos).and_then(value_as_param_str)
    }

    pub fn get_param_bool_or_pos(&self, name: &str, pos: usize) -> Option<bool> {
        self.get_param_or_pos(name, pos).and_then(Value::as_bool)
    }

    /// Converts object, positional array, or scalar `params` into a JSON object mapped
    /// by field declaration order, matching Go `BindParams`.
    pub fn bind_positional_params(&self, fields: &[&str]) -> Value {
        let Some(p) = self.params.as_ref() else {
            return Value::Object(serde_json::Map::new());
        };
        match p {
            Value::Object(_) => p.clone(),
            Value::Array(arr) => {
                let mut map = serde_json::Map::new();
                for (name, val) in fields.iter().zip(arr.iter()) {
                    map.insert((*name).to_string(), val.clone());
                }
                Value::Object(map)
            }
            Value::Null => Value::Object(serde_json::Map::new()),
            scalar => {
                let mut map = serde_json::Map::new();
                if let Some(&first) = fields.first() {
                    map.insert(first.to_string(), scalar.clone());
                }
                Value::Object(map)
            }
        }
    }

    pub fn params_object(&self) -> serde_json::Map<String, Value> {
        self.params
            .as_ref()
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default()
    }
}

fn value_as_param_str(v: &Value) -> Option<String> {
    if let Some(s) = v.as_str() {
        Some(s.to_string())
    } else if v.is_number() || v.is_boolean() {
        Some(v.to_string())
    } else {
        None
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    pub fn success(id: Option<Value>, result: Value) -> Self {
        Self {
            jsonrpc: RPC_VERSION.to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn success_null(id: Option<Value>) -> Self {
        Self {
            jsonrpc: RPC_VERSION.to_string(),
            id,
            result: None,
            error: None,
        }
    }

    pub fn error(id: Option<Value>, code: i32, msg: impl Into<String>, data: Option<Value>) -> Self {
        JsonRpcError::new(code, msg, data).into_response(id)
    }
}

pub enum ParsedRequests {
    Single(JsonRpcRequest),
    Batch(Vec<JsonRpcRequest>),
}

pub fn parse_requests(data: &[u8]) -> Result<ParsedRequests, JsonRpcError> {
    let trimmed = trim_ascii_whitespace(data);
    if trimmed.is_empty() {
        return Err(JsonRpcError::new(PARSE_ERROR, "empty body", None));
    }
    match trimmed[0] {
        b'{' => {
            let req: JsonRpcRequest = serde_json::from_slice(trimmed).map_err(|e| {
                JsonRpcError::new(PARSE_ERROR, "invalid json", Some(json!(e.to_string())))
            })?;
            req.validate()?;
            Ok(ParsedRequests::Single(req))
        }
        b'[' => {
            let arr: Vec<JsonRpcRequest> = serde_json::from_slice(trimmed).map_err(|e| {
                JsonRpcError::new(PARSE_ERROR, "invalid json", Some(json!(e.to_string())))
            })?;
            if arr.is_empty() {
                return Err(JsonRpcError::new(INVALID_REQUEST, "empty batch", None));
            }
            for r in &arr {
                r.validate()?;
            }
            Ok(ParsedRequests::Batch(arr))
        }
        _ => Err(JsonRpcError::new(
            PARSE_ERROR,
            "invalid json: not object/array",
            None,
        )),
    }
}

fn trim_ascii_whitespace(mut data: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = data.split_first() {
        if first.is_ascii_whitespace() {
            data = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = data.split_last() {
        if last.is_ascii_whitespace() {
            data = rest;
        } else {
            break;
        }
    }
    data
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrincipalType {
    Anonymous,
    Agent,
    User,
    ApiKey,
    McpDelegation,
}

#[derive(Debug, Clone)]
pub struct Principal {
    pub kind: PrincipalType,
    pub user_uuid: String,
    pub client_uuid: String,
    pub lease_id: String,
    pub is_api_key: bool,
    pub roles: Vec<String>,
}

impl Principal {
    pub fn anonymous() -> Self {
        Self {
            kind: PrincipalType::Anonymous,
            user_uuid: String::new(),
            client_uuid: String::new(),
            lease_id: String::new(),
            is_api_key: false,
            roles: vec![ROLE_GUEST.to_string()],
        }
    }

    pub fn agent(client_uuid: impl Into<String>) -> Self {
        Self {
            kind: PrincipalType::Agent,
            user_uuid: String::new(),
            client_uuid: client_uuid.into(),
            lease_id: String::new(),
            is_api_key: false,
            roles: vec![ROLE_CLIENT.to_string()],
        }
    }

    pub fn user(user_uuid: impl Into<String>) -> Self {
        Self {
            kind: PrincipalType::User,
            user_uuid: user_uuid.into(),
            client_uuid: String::new(),
            lease_id: String::new(),
            is_api_key: false,
            roles: vec![ROLE_ADMIN.to_string()],
        }
    }

    pub fn api_key() -> Self {
        Self {
            kind: PrincipalType::ApiKey,
            user_uuid: String::new(),
            client_uuid: String::new(),
            lease_id: String::new(),
            is_api_key: true,
            roles: vec![ROLE_ADMIN.to_string()],
        }
    }

    pub fn primary_role(&self) -> &str {
        if self.roles.is_empty() {
            return ROLE_GUEST;
        }
        let mut best = self.roles[0].as_str();
        let mut best_lv = role_level(best);
        for r in &self.roles[1..] {
            let lv = role_level(r);
            if lv > best_lv {
                best_lv = lv;
                best = r.as_str();
            }
        }
        best
    }

    pub fn has_role(&self, role: &str) -> bool {
        self.roles.iter().any(|r| r == role)
    }
}

fn role_level(role: &str) -> i32 {
    match role {
        ROLE_ADMIN => 2,
        ROLE_CLIENT => 1,
        _ => 0,
    }
}

#[derive(Debug, Clone)]
pub struct ContextMeta {
    pub principal: Principal,
    pub permission: String,
    pub user_uuid: String,
    pub user: Option<User>,
    pub session_token: String,
    pub client_uuid: String,
    pub client_token: String,
    pub remote_ip: String,
    pub user_agent: String,
    pub temp_share_valid: bool,
    pub sensitive_2fa_verified: bool,
}

impl Default for ContextMeta {
    fn default() -> Self {
        Self {
            principal: Principal::anonymous(),
            permission: ROLE_GUEST.to_string(),
            user_uuid: String::new(),
            user: None,
            session_token: String::new(),
            client_uuid: String::new(),
            client_token: String::new(),
            remote_ip: String::new(),
            user_agent: String::new(),
            temp_share_valid: false,
            sensitive_2fa_verified: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParamMeta {
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub r#type: String,
    #[serde(skip_serializing_if = "is_false", default)]
    pub required: bool,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub description: String,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MethodMeta {
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub summary: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub description: String,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub params: Vec<ParamMeta>,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub returns: String,
}

impl MethodMeta {
    pub fn simple(name: impl Into<String>, summary: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            summary: summary.into(),
            description: String::new(),
            params: Vec::new(),
            returns: String::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct AclRule {
    pattern: String,
    min_role: String,
    specificity: i32,
}

fn compute_specificity(pattern: &str) -> i32 {
    let mut has_wildcard = false;
    let mut literal = 0i32;
    for c in pattern.chars() {
        if c == '*' {
            has_wildcard = true;
        } else {
            literal += 1;
        }
    }
    if !has_wildcard {
        1 << 20
    } else {
        literal
    }
}

pub fn wildcard_match(pattern: &str, s: &str) -> bool {
    let pb = pattern.as_bytes();
    let sb = s.as_bytes();
    let (mut p, mut str_i) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut str_backup = 0usize;

    while str_i < sb.len() {
        if p < pb.len() && pb[p] == sb[str_i] {
            p += 1;
            str_i += 1;
        } else if p < pb.len() && pb[p] == b'*' {
            star = Some(p);
            str_backup = str_i;
            p += 1;
        } else if let Some(st) = star {
            p = st + 1;
            str_backup += 1;
            str_i = str_backup;
        } else {
            return false;
        }
    }
    while p < pb.len() && pb[p] == b'*' {
        p += 1;
    }
    p == pb.len()
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub type RpcHandler = Arc<
    dyn Fn(ContextMeta, JsonRpcRequest) -> BoxFuture<'static, Result<Value, JsonRpcError>>
        + Send
        + Sync,
>;

pub struct RpcRegistry {
    handlers: RwLock<HashMap<String, RpcHandler>>,
    metas: RwLock<HashMap<String, MethodMeta>>,
    acl: RwLock<Vec<AclRule>>,
    sensitive: RwLock<HashSet<String>>,
}

impl RpcRegistry {
    pub fn new() -> Arc<Self> {
        let reg = Arc::new(Self {
            handlers: RwLock::new(HashMap::new()),
            metas: RwLock::new(HashMap::new()),
            acl: RwLock::new(Vec::new()),
            sensitive: RwLock::new(HashSet::new()),
        });
        reg.allow("*", ROLE_ADMIN);
        reg.allow("common:*", ROLE_GUEST);
        reg.allow("guest:*", ROLE_GUEST);
        reg.allow("public:*", ROLE_GUEST);
        reg.allow("rpc.*", ROLE_GUEST);
        reg.allow("rpc:*", ROLE_GUEST);
        reg.allow("client:*", ROLE_CLIENT);
        reg.allow("admin:*", ROLE_ADMIN);

        // Register internal rpc.* methods
        let reg_methods = Arc::downgrade(&reg);
        reg.register_internal(
            "rpc.methods",
            Arc::new(move |_meta, req| {
                let reg_weak = reg_methods.clone();
                Box::pin(async move {
                    let show_internal = req
                        .get_param_bool_or_pos("internal", 0)
                        .unwrap_or(false);
                    let list = reg_weak
                        .upgrade()
                        .map(|r| r.list_methods(show_internal))
                        .unwrap_or_default();
                    Ok(json!(list))
                })
            }),
            MethodMeta {
                name: "rpc.methods".into(),
                summary: "List methods".into(),
                description: "Return the list of currently callable methods. By default, internal methods are not included. Pass internal=true to include them.".into(),
                params: vec![ParamMeta {
                    name: "internal".into(),
                    r#type: "bool".into(),
                    required: false,
                    description: "Whether to include internal rpc.* methods".into(),
                }],
                returns: "[]string".into(),
            },
        );

        reg.register_internal(
            "rpc.version",
            Arc::new(|_meta, _req| Box::pin(async { Ok(json!(RPC_VERSION)) })),
            MethodMeta {
                name: "rpc.version".into(),
                summary: "Return the RPC version".into(),
                description: String::new(),
                params: Vec::new(),
                returns: "string".into(),
            },
        );

        reg.register_internal(
            "rpc.ping",
            Arc::new(|_meta, _req| Box::pin(async { Ok(json!("pong")) })),
            MethodMeta {
                name: "rpc.ping".into(),
                summary: "Health check, returns pong".into(),
                description: String::new(),
                params: Vec::new(),
                returns: "string".into(),
            },
        );

        let reg_help = Arc::downgrade(&reg);
        reg.register_internal(
            "rpc.help",
            Arc::new(move |_meta, req| {
                let reg_weak = reg_help.clone();
                Box::pin(async move {
                    let target = req.get_param_str_or_pos("method", 0).unwrap_or_default();
                    let Some(r) = reg_weak.upgrade() else {
                        return Err(JsonRpcError::new(INTERNAL_ERROR, "registry dropped", None));
                    };
                    if !target.is_empty() {
                        if let Some(meta) = r.get_meta(&target) {
                            return Ok(serde_json::to_value(meta).unwrap_or(Value::Null));
                        }
                        return Err(JsonRpcError::new(INVALID_REQUEST, "method not found", None));
                    }
                    Ok(serde_json::to_value(r.list_metas(true)).unwrap_or(json!([])))
                })
            }),
            MethodMeta {
                name: "rpc.help".into(),
                summary: "Get method help".into(),
                description: "Returns detailed metadata for the specified method if given.".into(),
                params: vec![ParamMeta {
                    name: "method".into(),
                    r#type: "string".into(),
                    required: false,
                    description: "Target method name (mutually exclusive with list)".into(),
                }],
                returns: "MethodMeta".into(),
            },
        );

        reg
    }

    pub fn allow(&self, pattern: &str, min_role: &str) {
        let rule = AclRule {
            pattern: pattern.to_string(),
            min_role: min_role.to_string(),
            specificity: compute_specificity(pattern),
        };
        let mut acl = self.acl.write().unwrap();
        if let Some(existing) = acl.iter_mut().find(|r| r.pattern == pattern) {
            *existing = rule;
        } else {
            acl.push(rule);
        }
    }

    pub fn mark_sensitive(&self, method: &str) {
        self.sensitive.write().unwrap().insert(method.to_string());
    }

    pub fn is_sensitive(&self, method: &str) -> bool {
        self.sensitive.read().unwrap().contains(method)
    }

    pub fn resolve_min_role(&self, method: &str) -> String {
        let normalized = if !method.contains(':') && !method.starts_with("rpc.") {
            format!("{DEFAULT_NAMESPACE}:{method}")
        } else {
            method.to_string()
        };
        let acl = self.acl.read().unwrap();
        let mut best_spec = -1;
        let mut best_role = ROLE_ADMIN.to_string();
        let mut matched = false;
        for rule in acl.iter() {
            if !wildcard_match(&rule.pattern, &normalized) {
                continue;
            }
            if rule.specificity > best_spec
                || (rule.specificity == best_spec
                    && role_level(&rule.min_role) > role_level(&best_role))
            {
                best_spec = rule.specificity;
                best_role = rule.min_role.clone();
                matched = true;
            }
        }
        if !matched {
            ROLE_ADMIN.to_string()
        } else {
            best_role
        }
    }

    pub fn check_principal(&self, principal: &Principal, method: &str) -> bool {
        let min = self.resolve_min_role(method);
        if min == ROLE_GUEST {
            return true;
        }
        principal.has_role(&min)
    }

    fn register_internal(&self, method: &str, handler: RpcHandler, meta: MethodMeta) {
        let mut h = self.handlers.write().unwrap();
        h.entry(method.to_string()).or_insert(handler);
        drop(h);
        self.metas
            .write()
            .unwrap()
            .insert(method.to_string(), meta);
    }

    pub fn register(&self, method: &str, handler: RpcHandler, meta: MethodMeta) -> Result<(), String> {
        let m = method.trim();
        if m.is_empty() {
            return Err("method empty".to_string());
        }
        if m.starts_with("rpc.") {
            return Err("method prefix 'rpc.' is reserved".to_string());
        }
        let mut h = self.handlers.write().unwrap();
        if h.contains_key(m) {
            return Err(format!("method already registered: {m}"));
        }
        h.insert(m.to_string(), handler);
        drop(h);
        self.metas.write().unwrap().insert(m.to_string(), meta);
        Ok(())
    }

    pub fn register_group(
        &self,
        group: &str,
        name: &str,
        handler: RpcHandler,
        summary: &str,
    ) -> Result<(), String> {
        let g = if group.is_empty() {
            DEFAULT_NAMESPACE
        } else {
            group
        };
        let full = format!("{g}:{name}");
        self.register(&full, handler, MethodMeta::simple(full.clone(), summary))
    }

    pub fn get_handler(&self, method: &str) -> Option<RpcHandler> {
        self.handlers.read().unwrap().get(method).cloned()
    }

    pub fn get_meta(&self, method: &str) -> Option<MethodMeta> {
        self.metas.read().unwrap().get(method).cloned()
    }

    pub fn list_methods(&self, include_internal: bool) -> Vec<String> {
        let h = self.handlers.read().unwrap();
        let mut out: Vec<String> = h
            .keys()
            .filter(|m| include_internal || !m.starts_with("rpc."))
            .cloned()
            .collect();
        out.sort();
        out
    }

    pub fn list_metas(&self, include_internal: bool) -> Vec<MethodMeta> {
        let names = self.list_methods(include_internal);
        let metas = self.metas.read().unwrap();
        names
            .into_iter()
            .map(|n| match metas.get(&n) {
                Some(m) => MethodMeta::simple(m.name.clone(), m.summary.clone()),
                None => MethodMeta::simple(n, ""),
            })
            .collect()
    }
}
