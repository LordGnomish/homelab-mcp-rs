use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::McpError;

pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Option<Value>,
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
}

impl ToolRegistry {
    pub fn new() -> Self {
        Self {
            tools: BTreeMap::new(),
        }
    }

    pub fn register<T: ToolHandler + 'static>(&mut self, handler: T) {
        let name = handler.definition().name;
        self.tools.insert(name, Arc::new(handler));
    }

    pub fn len(&self) -> usize {
        self.tools.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }

    pub fn list(&self) -> Vec<ToolDefinition> {
        self.tools.values().map(|h| h.definition()).collect()
    }

    pub fn get(&self, name: &str) -> Option<Arc<dyn ToolHandler>> {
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

                let Some(handler) = self.get(tool_name) else {
                    return Some(JsonRpcResponse::err(
                        req.id,
                        -32601,
                        format!("Unknown tool: {tool_name}"),
                    ));
                };

                match handler.call(arguments).await {
                    Ok(value) => {
                        let text = match value {
                            Value::String(s) => s,
                            other => {
                                serde_json::to_string(&other).unwrap_or_else(|_| "{}".to_string())
                            }
                        };
                        Some(JsonRpcResponse::ok(
                            req.id,
                            json!({
                                "content": [{ "type": "text", "text": text }],
                                "isError": false
                            }),
                        ))
                    }
                    Err(err) => Some(JsonRpcResponse::ok(
                        req.id,
                        json!({
                            "content": [{ "type": "text", "text": err.to_string() }],
                            "isError": true
                        }),
                    )),
                }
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
