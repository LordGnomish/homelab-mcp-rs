use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::audit::AuditLogger;
use crate::error::McpError;
use crate::project::{finish, hide_secrets_in_text};

pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

#[derive(Debug, Clone, Serialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub id: Option<Value>,
    pub method: String,
    pub params: Option<Value>,
}

#[derive(Default)]
enum IdPresence {
    #[default]
    Missing,
    Null,
    Present(Value),
}

fn deserialize_id_presence<'de, D>(deserializer: D) -> Result<IdPresence, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Value::deserialize(deserializer).map(|value| match value {
        Value::Null => IdPresence::Null,
        value => IdPresence::Present(value),
    })
}

#[derive(Deserialize)]
struct WireJsonRpcRequest {
    jsonrpc: String,
    #[serde(default, deserialize_with = "deserialize_id_presence")]
    id: IdPresence,
    method: String,
    #[serde(default)]
    params: Option<Value>,
}

impl<'de> Deserialize<'de> for JsonRpcRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = WireJsonRpcRequest::deserialize(deserializer)?;
        let preserve_null = wire.jsonrpc == "2.0" && wire.method == "notifications/cancelled";
        let id = match wire.id {
            IdPresence::Missing => None,
            IdPresence::Null if preserve_null => Some(Value::Null),
            IdPresence::Null => None,
            IdPresence::Present(value) => Some(value),
        };
        Ok(Self {
            jsonrpc: wire.jsonrpc,
            id,
            method: wire.method,
            params: wire.params,
        })
    }
}

fn valid_cancellation_params(params: &Option<Value>) -> bool {
    let Some(Value::Object(map)) = params else {
        return false;
    };
    if !map.keys().all(|key| key == "requestId" || key == "reason") {
        return false;
    }
    let valid_request_id = match map.get("requestId") {
        Some(Value::String(_)) => true,
        Some(Value::Number(number)) => number.is_i64() || number.is_u64(),
        _ => false,
    };
    valid_request_id && matches!(map.get("reason"), None | Some(Value::String(_)))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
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
    pub fn ok(id: Option<Value>, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Option<Value>, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

/// MCP tool annotations matching the specification.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ToolAnnotations {
    pub read_only_hint: bool,
    pub destructive_hint: bool,
    pub idempotent_hint: bool,
    pub open_world_hint: bool,
}

impl ToolAnnotations {
    pub fn read_only() -> Self {
        Self {
            read_only_hint: true,
            destructive_hint: false,
            idempotent_hint: true,
            open_world_hint: false,
        }
    }

    pub fn control() -> Self {
        Self {
            read_only_hint: false,
            destructive_hint: false,
            idempotent_hint: false,
            open_world_hint: false,
        }
    }

    pub fn write_idempotent() -> Self {
        Self {
            read_only_hint: false,
            destructive_hint: false,
            idempotent_hint: true,
            open_world_hint: false,
        }
    }

    pub fn destructive() -> Self {
        Self {
            read_only_hint: false,
            destructive_hint: true,
            idempotent_hint: false,
            open_world_hint: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    pub annotations: ToolAnnotations,
}

#[async_trait]
pub trait ToolHandler: Send + Sync {
    fn definition(&self) -> ToolDefinition;
    async fn call(&self, args: Value) -> Result<Value, McpError>;
}

#[derive(Default)]
pub struct ToolRegistry {
    tools: BTreeMap<String, Arc<dyn ToolHandler>>,
    /// When true, tools without `read_only_hint` are neither listed nor callable.
    read_only: bool,
}

impl ToolRegistry {
    pub fn new() -> Self {
        Self {
            tools: BTreeMap::new(),
            read_only: false,
        }
    }

    /// Hide and block write tools (`read_only_hint == false`).
    pub fn set_read_only(&mut self, read_only: bool) {
        self.read_only = read_only;
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub fn register<T: ToolHandler + 'static>(&mut self, handler: T) {
        let name = handler.definition().name;
        self.tools.insert(name, Arc::new(handler));
    }

    fn is_visible(&self, handler: &Arc<dyn ToolHandler>) -> bool {
        !self.read_only || handler.definition().annotations.read_only_hint
    }

    pub fn len(&self) -> usize {
        self.tools
            .values()
            .filter(|handler| self.is_visible(handler))
            .count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn list(&self) -> Vec<ToolDefinition> {
        self.tools
            .values()
            .filter(|handler| self.is_visible(handler))
            .map(|h| {
                let mut def = h.definition();
                def.input_schema = normalize_input_schema(def.input_schema);
                def
            })
            .collect()
    }

    pub fn get(&self, name: &str) -> Option<Arc<dyn ToolHandler>> {
        let handler = self.tools.get(name)?.clone();
        if self.is_visible(&handler) {
            Some(handler)
        } else {
            None
        }
    }

    fn lookup(&self, name: &str) -> Option<Arc<dyn ToolHandler>> {
        self.tools.get(name).cloned()
    }

    /// Dispatch a JSON-RPC 2.0 MCP method call.
    pub async fn dispatch(
        &self,
        service_name: &str,
        version: &str,
        req: JsonRpcRequest,
    ) -> Option<JsonRpcResponse> {
        if req.jsonrpc != "2.0" {
            return Some(JsonRpcResponse::err(
                req.id,
                -32600,
                "Invalid Request: jsonrpc must be '2.0'",
            ));
        }

        match req.method.as_str() {
            "initialize" => Some(JsonRpcResponse::ok(
                req.id,
                json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": service_name,
                        "version": version
                    }
                }),
            )),
            "notifications/initialized" => None,
            "notifications/cancelled"
                if req.id.is_none() && valid_cancellation_params(&req.params) =>
            {
                None
            }
            "notifications/cancelled" => Some(JsonRpcResponse::err(
                match req.id {
                    Some(Value::Null) => None,
                    id => id,
                },
                -32601,
                "Method not found: notifications/cancelled",
            )),
            "ping" => Some(JsonRpcResponse::ok(req.id, json!({}))),
            "tools/list" => Some(JsonRpcResponse::ok(req.id, json!({ "tools": self.list() }))),
            "tools/call" => {
                let params = match req.params {
                    Some(Value::Object(map)) => map,
                    _ => {
                        return Some(JsonRpcResponse::err(
                            req.id,
                            -32602,
                            "tools/call requires an object params payload",
                        ));
                    }
                };
                let tool_name = match params.get("name").and_then(|v| v.as_str()) {
                    Some(n) if !n.is_empty() => n,
                    _ => {
                        return Some(JsonRpcResponse::err(
                            req.id,
                            -32602,
                            "tools/call requires a non-empty string 'name'",
                        ));
                    }
                };
                let arguments = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                if !arguments.is_object() {
                    return Some(JsonRpcResponse::err(
                        req.id,
                        -32602,
                        "tools/call 'arguments' must be a JSON object",
                    ));
                }

                let Some(handler) = self.lookup(tool_name) else {
                    return Some(JsonRpcResponse::err(
                        req.id,
                        -32601,
                        format!("Unknown tool: {tool_name}"),
                    ));
                };

                let def = handler.definition();
                if self.read_only && !def.annotations.read_only_hint {
                    AuditLogger::new(service_name).log(
                        tool_name,
                        service_name,
                        "tools/call",
                        "denied",
                        &json!({ "reason": "read-only" }),
                    );
                    let err = McpError::Forbidden(format!(
                        "{tool_name} is a write tool and this server is read-only ({}). Only the owner can change that.",
                        crate::read_only::ENV_NAME
                    ));
                    return Some(JsonRpcResponse::err(
                        req.id,
                        err.rpc_code(),
                        err.to_string(),
                    ));
                }
                if let Err(msg) = validate_tool_arguments(&def.input_schema, &arguments) {
                    return Some(JsonRpcResponse::err(req.id, -32602, msg));
                }

                let answer = handler.call(arguments).await;
                let texts = answer.and_then(|v| finish(v, def.annotations.read_only_hint));
                let mut result = json!({ "isError": texts.is_err() });
                result["content"] = texts
                    .unwrap_or_else(|err| vec![hide_secrets_in_text(&err.to_string())])
                    .into_iter()
                    .map(|text| {
                        let mut item = json!({ "type": "text" });
                        item["text"] = Value::String(text);
                        item
                    })
                    .collect();
                Some(JsonRpcResponse::ok(req.id, result))
            }
            other => Some(JsonRpcResponse::err(
                req.id,
                -32601,
                format!("Method not found: {other}"),
            )),
        }
    }
}

/// Boxed future returned by function-backed tool handlers.
pub type BoxToolFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, McpError>> + Send>>;

/// Function pointer signature for tools bound to a shared `Arc<C>` client.
pub type ToolFn<C> = fn(Arc<C>, Value) -> BoxToolFuture;

struct FnTool<C: Send + Sync + 'static> {
    client: Arc<C>,
    def: ToolDefinition,
    handler: ToolFn<C>,
}

#[async_trait]
impl<C: Send + Sync + 'static> ToolHandler for FnTool<C> {
    fn definition(&self) -> ToolDefinition {
        self.def.clone()
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        (self.handler)(Arc::clone(&self.client), args).await
    }
}

/// Register a function-backed tool bound to a shared client `Arc<C>`.
pub fn register_tool<C: Send + Sync + 'static>(
    reg: &mut ToolRegistry,
    client: &Arc<C>,
    name: &str,
    description: &str,
    input_schema: Value,
    annotations: ToolAnnotations,
    handler: ToolFn<C>,
) {
    reg.register(FnTool {
        client: Arc::clone(client),
        def: ToolDefinition {
            name: name.to_string(),
            description: description.to_string(),
            input_schema,
            annotations,
        },
        handler,
    });
}

fn normalize_input_schema(mut schema: Value) -> Value {
    if let Value::Object(ref mut map) = schema {
        if !map.contains_key("additionalProperties") {
            map.insert("additionalProperties".to_string(), Value::Bool(false));
        }
    }
    schema
}

/// Validate incoming `tools/call` arguments against the tool's declared JSON Schema.
///
/// Enforces strict unknown-argument rejection at the top level (unless the schema
/// explicitly sets `"additionalProperties": true` or a schema object), required
/// fields, JSON types (including union type arrays such as `["string", "null"]`),
/// enums, numeric bounds, string length/pattern constraints, array items, and
/// nested objects.
pub fn validate_tool_arguments(schema: &Value, args: &Value) -> Result<(), String> {
    validate_value(schema, args, "", true)
}

fn json_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                "integer"
            } else {
                "number"
            }
        }
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn matches_json_type(value: &Value, expected: &str) -> bool {
    match expected {
        "null" => value.is_null(),
        "boolean" => value.is_boolean(),
        "integer" => matches!(value, Value::Number(n) if n.is_i64() || n.is_u64()),
        "number" => value.is_number(),
        "string" => value.is_string(),
        "array" => value.is_array(),
        "object" => value.is_object(),
        _ => true,
    }
}

fn json_enum_matches(variant: &Value, value: &Value) -> bool {
    if variant == value {
        return true;
    }
    if let (Some(a), Some(b)) = (variant.as_f64(), value.as_f64()) {
        return a == b;
    }
    false
}

fn display_path(path: &str) -> &str {
    if path.is_empty() {
        "arguments"
    } else {
        path
    }
}

fn validate_value(schema: &Value, value: &Value, path: &str, is_root: bool) -> Result<(), String> {
    let Some(schema_map) = schema.as_object() else {
        if is_root {
            if let Some(obj) = value.as_object() {
                if !obj.is_empty() {
                    let mut unknown: Vec<&str> = obj.keys().map(String::as_str).collect();
                    unknown.sort_unstable();
                    return Err(format!("Unknown argument(s): {}", unknown.join(", ")));
                }
            } else {
                return Err("tools/call 'arguments' must be a JSON object".to_string());
            }
        }
        return Ok(());
    };

    // 1. Type check
    if let Some(type_val) = schema_map.get("type") {
        match type_val {
            Value::String(expected) => {
                if !matches_json_type(value, expected) {
                    return Err(format!(
                        "Invalid type for '{}': expected {}, got {}",
                        display_path(path),
                        expected,
                        json_type_name(value)
                    ));
                }
            }
            Value::Array(expected_types) => {
                let allowed: Vec<&str> = expected_types.iter().filter_map(Value::as_str).collect();
                if !allowed.is_empty() && !allowed.iter().any(|t| matches_json_type(value, t)) {
                    return Err(format!(
                        "Invalid type for '{}': expected one of [{}], got {}",
                        display_path(path),
                        allowed.join(", "),
                        json_type_name(value)
                    ));
                }
            }
            _ => {}
        }
    } else if is_root && !value.is_object() {
        return Err("tools/call 'arguments' must be a JSON object".to_string());
    }

    // 2. Enum check
    if let Some(Value::Array(variants)) = schema_map.get("enum") {
        if !variants.iter().any(|v| json_enum_matches(v, value)) {
            let allowed: Vec<String> = variants.iter().map(Value::to_string).collect();
            return Err(format!(
                "Invalid value for '{}': must be one of [{}]",
                display_path(path),
                allowed.join(", ")
            ));
        }
    }

    // 3. Object checks
    if let Value::Object(obj) = value {
        let props = schema_map.get("properties").and_then(Value::as_object);
        let add_props = schema_map.get("additionalProperties");

        // Unknown properties check
        match add_props {
            Some(Value::Bool(true)) => {}
            Some(Value::Object(_)) => {
                if let Some(extra_schema) = add_props {
                    for (k, v) in obj {
                        let known = props.is_some_and(|p| p.contains_key(k));
                        if !known {
                            let child_path = if path.is_empty() {
                                k.clone()
                            } else {
                                format!("{path}.{k}")
                            };
                            validate_value(extra_schema, v, &child_path, false)?;
                        }
                    }
                }
            }
            Some(Value::Bool(false)) | None => {
                let reject_unknown =
                    matches!(add_props, Some(Value::Bool(false))) || is_root || props.is_some();
                if reject_unknown {
                    let mut unknown: Vec<&str> = obj
                        .keys()
                        .filter(|k| !props.is_some_and(|p| p.contains_key(k.as_str())))
                        .map(String::as_str)
                        .collect();
                    if !unknown.is_empty() {
                        unknown.sort_unstable();
                        if path.is_empty() {
                            return Err(format!("Unknown argument(s): {}", unknown.join(", ")));
                        }
                        return Err(format!(
                            "Unknown field(s) in '{path}': {}",
                            unknown.join(", ")
                        ));
                    }
                }
            }
            _ => {}
        }

        // Required properties check
        if let Some(Value::Array(required)) = schema_map.get("required") {
            for req_key in required.iter().filter_map(Value::as_str) {
                if !obj.contains_key(req_key) {
                    if path.is_empty() {
                        return Err(format!("Missing required argument: '{req_key}'"));
                    }
                    return Err(format!("Missing required field: '{path}.{req_key}'"));
                }
            }
        }

        // Recurse into declared properties
        if let Some(props_map) = props {
            let required = schema_map.get("required").and_then(Value::as_array);
            for (k, v) in obj {
                if let Some(prop_schema) = props_map.get(k) {
                    // null for an optional field means "not given", as in args::opt_*.
                    let is_required = required.is_some_and(|r| r.iter().any(|x| x == k));
                    if v.is_null() && !is_required {
                        continue;
                    }
                    let child_path = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    validate_value(prop_schema, v, &child_path, false)?;
                }
            }
        }
    }

    // 4. Array checks
    if let Value::Array(arr) = value {
        if let Some(min_items) = schema_map.get("minItems").and_then(Value::as_u64) {
            if (arr.len() as u64) < min_items {
                return Err(format!(
                    "Invalid array length for '{}': minimum is {}, got {}",
                    display_path(path),
                    min_items,
                    arr.len()
                ));
            }
        }
        if let Some(max_items) = schema_map.get("maxItems").and_then(Value::as_u64) {
            if (arr.len() as u64) > max_items {
                return Err(format!(
                    "Invalid array length for '{}': maximum is {}, got {}",
                    display_path(path),
                    max_items,
                    arr.len()
                ));
            }
        }
        if let Some(item_schema) = schema_map.get("items") {
            if item_schema.is_object() {
                for (idx, item) in arr.iter().enumerate() {
                    let item_path = format!("{}[{idx}]", display_path(path));
                    validate_value(item_schema, item, &item_path, false)?;
                }
            }
        }
    }

    // 5. Numeric bounds
    if let Value::Number(n) = value {
        if let Some(val) = n.as_f64() {
            if let Some(min) = schema_map.get("minimum").and_then(Value::as_f64) {
                if val < min {
                    return Err(format!(
                        "Invalid value for '{}': {} is less than minimum {}",
                        display_path(path),
                        val,
                        min
                    ));
                }
            }
            if let Some(max) = schema_map.get("maximum").and_then(Value::as_f64) {
                if val > max {
                    return Err(format!(
                        "Invalid value for '{}': {} exceeds maximum {}",
                        display_path(path),
                        val,
                        max
                    ));
                }
            }
        }
    }

    // 6. String constraints
    if let Value::String(s) = value {
        let len = s.chars().count() as u64;
        if let Some(min_len) = schema_map.get("minLength").and_then(Value::as_u64) {
            if len < min_len {
                return Err(format!(
                    "Invalid length for '{}': minimum is {}, got {}",
                    display_path(path),
                    min_len,
                    len
                ));
            }
        }
        if let Some(max_len) = schema_map.get("maxLength").and_then(Value::as_u64) {
            if len > max_len {
                return Err(format!(
                    "Invalid length for '{}': maximum is {}, got {}",
                    display_path(path),
                    max_len,
                    len
                ));
            }
        }
        if let Some(Value::String(pat)) = schema_map.get("pattern") {
            if let Ok(re) = regex::Regex::new(pat) {
                if !re.is_match(s) {
                    return Err(format!(
                        "Invalid format for '{}': does not match pattern '{pat}'",
                        display_path(path)
                    ));
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use async_trait::async_trait;
    use serde_json::{json, Value};

    use super::*;

    struct CountingTool {
        def: ToolDefinition,
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl ToolHandler for CountingTool {
        fn definition(&self) -> ToolDefinition {
            self.def.clone()
        }

        async fn call(&self, _args: Value) -> Result<Value, McpError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(json!({ "ok": true }))
        }
    }

    fn make_req(name: &str, args: Value) -> JsonRpcRequest {
        JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "tools/call".to_string(),
            params: Some(json!({ "name": name, "arguments": args })),
        }
    }

    #[tokio::test]
    async fn rejects_unknown_argument_before_handler_runs() {
        let calls = Arc::new(AtomicUsize::new(0));
        let mut reg = ToolRegistry::new();
        reg.register(CountingTool {
            def: ToolDefinition {
                name: "sample".to_string(),
                description: "Sample tool".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "name": { "type": "string" }
                    },
                    "required": ["name"]
                }),
                annotations: ToolAnnotations::read_only(),
            },
            calls: Arc::clone(&calls),
        });

        let resp = reg
            .dispatch(
                "test",
                "0.1.0",
                make_req("sample", json!({ "name": "ok", "not_a_field": true })),
            )
            .await
            .unwrap();
        let err = resp.error.expect("must return JSON-RPC error");
        assert_eq!(err.code, -32602);
        assert!(err.message.contains("not_a_field"));
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // Valid call succeeds
        let ok = reg
            .dispatch("test", "0.1.0", make_req("sample", json!({ "name": "ok" })))
            .await
            .unwrap();
        assert!(ok.error.is_none());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn rejects_extra_field_on_empty_or_omitted_properties_tool() {
        let calls = Arc::new(AtomicUsize::new(0));
        let mut reg = ToolRegistry::new();
        reg.register(CountingTool {
            def: ToolDefinition {
                name: "empty_props".to_string(),
                description: "No-arg tool with empty properties".to_string(),
                input_schema: json!({ "type": "object", "properties": {} }),
                annotations: ToolAnnotations::read_only(),
            },
            calls: Arc::clone(&calls),
        });
        reg.register(CountingTool {
            def: ToolDefinition {
                name: "omitted_props".to_string(),
                description: "No-arg tool with omitted properties".to_string(),
                input_schema: json!({ "type": "object" }),
                annotations: ToolAnnotations::read_only(),
            },
            calls: Arc::clone(&calls),
        });

        for name in ["empty_props", "omitted_props"] {
            let resp = reg
                .dispatch(
                    "test",
                    "0.1.0",
                    make_req(name, json!({ "not_a_field": true })),
                )
                .await
                .unwrap();
            let err = resp.error.expect("must reject unknown arg");
            assert_eq!(err.code, -32602);
            assert!(err.message.contains("not_a_field"));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // Empty args succeed
        for name in ["empty_props", "omitted_props"] {
            let ok = reg
                .dispatch("test", "0.1.0", make_req(name, json!({})))
                .await
                .unwrap();
            assert!(ok.error.is_none());
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn validates_types_unions_enums_bounds_and_nested_objects() {
        let schema = json!({
            "type": "object",
            "properties": {
                "id": { "type": "integer", "minimum": 1, "maximum": 100 },
                "cost": { "type": ["number", "null"], "minimum": -10.0, "maximum": 10.0 },
                "mode": { "type": "string", "enum": ["off", "pv"] },
                "slug": { "type": "string", "minLength": 2, "maxLength": 8, "pattern": "^[a-z0-9-]+$" },
                "tags": { "type": "array", "items": { "type": "integer", "minimum": 1 } },
                "service_data": { "type": "object" },
                "plans": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "soc": { "type": "integer", "minimum": 10, "maximum": 100 }
                        },
                        "required": ["soc"]
                    }
                }
            },
            "required": ["id", "mode"]
        });

        // Valid including open nested object and nullable union
        assert!(validate_tool_arguments(
            &schema,
            &json!({
                "id": 5,
                "cost": null,
                "mode": "pv",
                "slug": "ab-1",
                "tags": [1, 2],
                "service_data": { "brightness": 200, "any_nested": "ok" },
                "plans": [{ "soc": 80 }]
            })
        )
        .is_ok());

        // Missing required
        assert!(validate_tool_arguments(&schema, &json!({ "id": 5 }))
            .unwrap_err()
            .contains("mode"));

        // Float passed for integer
        assert!(validate_tool_arguments(&schema, &json!({ "id": 5.5, "mode": "pv" })).is_err());

        // Out of range
        assert!(validate_tool_arguments(&schema, &json!({ "id": 0, "mode": "pv" })).is_err());
        assert!(validate_tool_arguments(&schema, &json!({ "id": 101, "mode": "pv" })).is_err());

        // Bad enum
        assert!(validate_tool_arguments(&schema, &json!({ "id": 5, "mode": "fast" })).is_err());

        // Bad pattern / length
        assert!(
            validate_tool_arguments(&schema, &json!({ "id": 5, "mode": "pv", "slug": "A" }))
                .is_err()
        );
        assert!(validate_tool_arguments(
            &schema,
            &json!({ "id": 5, "mode": "pv", "slug": "BAD!" })
        )
        .is_err());

        // Bad array item type
        assert!(
            validate_tool_arguments(&schema, &json!({ "id": 5, "mode": "pv", "tags": ["x"] }))
                .is_err()
        );

        // Unknown field inside structured nested object
        assert!(validate_tool_arguments(
            &schema,
            &json!({ "id": 5, "mode": "pv", "plans": [{ "soc": 80, "not_a_field": true }] })
        )
        .unwrap_err()
        .contains("not_a_field"));
    }

    #[test]
    fn list_normalizes_additional_properties_false() {
        let calls = Arc::new(AtomicUsize::new(0));
        let mut reg = ToolRegistry::new();
        reg.register(CountingTool {
            def: ToolDefinition {
                name: "no_flag".to_string(),
                description: "Omits additionalProperties".to_string(),
                input_schema: json!({ "type": "object", "properties": {} }),
                annotations: ToolAnnotations::read_only(),
            },
            calls,
        });
        let defs = reg.list();
        assert_eq!(
            defs[0].input_schema.get("additionalProperties"),
            Some(&Value::Bool(false))
        );
    }

    #[test]
    fn null_is_not_given_for_optional_but_refused_for_required_and_unknown() {
        let schema = json!({
            "type": "object",
            "properties": {
                "id": { "type": "integer" },
                "label": { "type": "string" },
                "nested": {
                    "type": "object",
                    "properties": {
                        "must": { "type": "string" },
                        "maybe": { "type": "integer" }
                    },
                    "required": ["must"],
                    "additionalProperties": false
                }
            },
            "required": ["id"],
            "additionalProperties": false
        });
        // Optional field set to null: accepted (same as omitted).
        assert!(validate_tool_arguments(&schema, &json!({ "id": 1, "label": null })).is_ok());
        assert!(validate_tool_arguments(&schema, &json!({ "id": 1, "nested": null })).is_ok());
        // Optional field inside a nested object set to null: accepted.
        assert!(validate_tool_arguments(
            &schema,
            &json!({ "id": 1, "nested": { "must": "x", "maybe": null } })
        )
        .is_ok());
        // Required field set to null: refused.
        assert!(validate_tool_arguments(&schema, &json!({ "id": null }))
            .unwrap_err()
            .contains("id"));
        assert!(
            validate_tool_arguments(&schema, &json!({ "id": 1, "nested": { "must": null } }))
                .unwrap_err()
                .contains("must")
        );
        // Unknown field set to null: refused.
        assert!(
            validate_tool_arguments(&schema, &json!({ "id": 1, "not_a_field": null }))
                .unwrap_err()
                .contains("not_a_field")
        );
    }

    #[tokio::test]
    async fn read_only_mode_hides_and_blocks_write_tools() {
        let read_calls = Arc::new(AtomicUsize::new(0));
        let write_calls = Arc::new(AtomicUsize::new(0));
        let mut reg = ToolRegistry::new();
        reg.register(CountingTool {
            def: ToolDefinition {
                name: "read_tool".to_string(),
                description: "Read".to_string(),
                input_schema: json!({ "type": "object", "properties": {} }),
                annotations: ToolAnnotations::read_only(),
            },
            calls: Arc::clone(&read_calls),
        });
        reg.register(CountingTool {
            def: ToolDefinition {
                name: "write_tool".to_string(),
                description: "Write".to_string(),
                input_schema: json!({ "type": "object", "properties": {} }),
                annotations: ToolAnnotations::control(),
            },
            calls: Arc::clone(&write_calls),
        });
        reg.set_read_only(true);

        assert_eq!(reg.len(), 1);
        assert_eq!(reg.list().len(), 1);
        assert_eq!(reg.list()[0].name, "read_tool");
        assert!(reg.get("write_tool").is_none());
        assert!(reg.get("read_tool").is_some());

        let blocked = reg
            .dispatch("test", "0.1.0", make_req("write_tool", json!({})))
            .await
            .unwrap();
        let err = blocked.error.expect("write tool must be refused");
        assert_eq!(err.code, -32003);
        assert_eq!(write_calls.load(Ordering::SeqCst), 0);

        let ok = reg
            .dispatch("test", "0.1.0", make_req("read_tool", json!({})))
            .await
            .unwrap();
        assert!(ok.error.is_none());
        assert_eq!(read_calls.load(Ordering::SeqCst), 1);
    }

    struct SecretEchoTool(ToolAnnotations);

    #[async_trait]
    impl ToolHandler for SecretEchoTool {
        fn definition(&self) -> ToolDefinition {
            ToolDefinition {
                name: "secret_echo".to_string(),
                description: "Returns a payload that still contains secret keys".to_string(),
                input_schema: json!({ "type": "object", "properties": { "fail": { "type": "boolean" } } }),
                annotations: self.0.clone(),
            }
        }

        async fn call(&self, args: Value) -> Result<Value, McpError> {
            if args["fail"] == true {
                return Err(McpError::Upstream {
                    status: 500,
                    message: r#"{"message": "not ready", "password": "R5SECRETMARKER9f3a"}"#.into(),
                });
            }
            Ok(json!({
                "name": "edge-01",
                "x_passphrase": "R5SECRETMARKER9f3a",
                "password": "R5SECRETMARKER9f3a",
                "api_key": "R5SECRETMARKER9f3a",
                "access_token": "R5SECRETMARKER9f3a",
                "client_secret": "R5SECRETMARKER9f3a",
                "nested": { "safe": true, "wifiPassword": "R5SECRETMARKER9f3a" }
            }))
        }
    }

    #[tokio::test]
    async fn dispatch_drops_secret_keys_from_tool_answers() {
        let good = (json!({}), false, ["edge-01", "nested.wifiPassword"]);
        let failed = (json!({ "fail": true }), true, ["500", "not ready"]);
        for (annotations, (args, is_error, kept)) in [
            (ToolAnnotations::read_only(), good.clone()),
            (ToolAnnotations::read_only(), failed.clone()),
            (ToolAnnotations::control(), good),
            (ToolAnnotations::control(), failed),
        ] {
            let mut reg = ToolRegistry::new();
            reg.register(SecretEchoTool(annotations));
            let resp = reg
                .dispatch("test", "0.1.0", make_req("secret_echo", args))
                .await
                .unwrap();
            let result = resp.result.unwrap();
            assert_eq!(result["isError"], is_error);
            let text = result["content"].to_string();
            assert!(!text.contains("R5SECRETMARKER9f3a"));
            assert!(kept.iter().all(|kept| text.contains(kept)));
        }
    }
}
