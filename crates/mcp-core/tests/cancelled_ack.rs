use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use mcp_core::error::McpError;
use mcp_core::protocol::{
    JsonRpcRequest, JsonRpcResponse, ToolAnnotations, ToolDefinition, ToolHandler, ToolRegistry,
};
use mcp_core::server::{build_router, HealthProbe, ServerConfig};
use mcp_core::upstream::{send, CallKind};
use serde_json::{json, Value};
use tokio::task::JoinHandle;

struct StaticHealth;

#[async_trait]
impl HealthProbe for StaticHealth {
    async fn check(&self) -> (bool, bool) {
        (false, true)
    }
}

struct CountingTool {
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl ToolHandler for CountingTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "counting".to_string(),
            description: "Synthetic counting tool".to_string(),
            input_schema: json!({"type": "object", "properties": {}}),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, _args: Value) -> Result<Value, McpError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(json!({"ok": true}))
    }
}

fn registry(calls: Arc<AtomicUsize>) -> ToolRegistry {
    let mut registry = ToolRegistry::new();
    registry.register(CountingTool { calls });
    registry
}

struct Harness {
    client: reqwest::Client,
    addr: SocketAddr,
    server: JoinHandle<()>,
    http_calls: Arc<AtomicUsize>,
    dispatch_calls: Arc<AtomicUsize>,
}

impl Harness {
    async fn new() -> Self {
        let http_calls = Arc::new(AtomicUsize::new(0));
        let dispatch_calls = Arc::new(AtomicUsize::new(0));
        let config = ServerConfig::with_defaults(
            "r19-cancelled-ack",
            "0.1.0",
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            "example-token",
        );
        let app = build_router(
            config,
            registry(Arc::clone(&http_calls)),
            Arc::new(StaticHealth),
        );
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        Self {
            client,
            addr,
            server,
            http_calls,
            dispatch_calls,
        }
    }

    async fn post_raw(&self, body: &str) -> (u16, String) {
        let request = self
            .client
            .post(format!("http://{}/mcp", self.addr))
            .header(reqwest::header::HOST, "localhost:8765")
            .header(reqwest::header::AUTHORIZATION, "Bearer example-token")
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.to_string());
        let mut response = send("R19 loopback", request, CallKind::Read).await.unwrap();
        let status = response.status();
        let body = response.body().await.unwrap();
        (status, body)
    }

    async fn post(&self, body: &Value) -> (u16, String) {
        self.post_raw(&serde_json::to_string(body).unwrap()).await
    }

    async fn dispatch(&self, body: &Value) -> Option<JsonRpcResponse> {
        let request: JsonRpcRequest = serde_json::from_value(body.clone()).unwrap();
        registry(Arc::clone(&self.dispatch_calls))
            .dispatch("r19-cancelled-ack", "0.1.0", request)
            .await
    }

    async fn assert_exchange(
        &self,
        body: &Value,
        expected_status: u16,
        expected_http: &str,
        expected_dispatch: Option<&str>,
    ) {
        let http = self.post(body).await;
        assert_eq!(http.0, expected_status, "HTTP body: {}", http.1);
        assert_eq!(http.1, expected_http);
        let dispatch = self.dispatch(body).await;
        match expected_dispatch {
            Some(expected) => {
                let response = dispatch.expect("expected a JSON-RPC response");
                assert_eq!(serde_json::to_string(&response).unwrap(), expected);
            }
            None => assert!(
                dispatch.is_none(),
                "unexpected dispatch response: {dispatch:?}"
            ),
        }
    }

    fn calls(&self) -> (usize, usize) {
        (
            self.http_calls.load(Ordering::SeqCst),
            self.dispatch_calls.load(Ordering::SeqCst),
        )
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn error(id: Option<Value>, code: i32, message: &str) -> String {
    serde_json::to_string(&JsonRpcResponse::err(id, code, message)).unwrap()
}

fn method_not_found(id: Option<Value>) -> String {
    error(id, -32601, "Method not found: notifications/cancelled")
}

fn ok(id: Option<Value>, result: Value) -> String {
    serde_json::to_string(&JsonRpcResponse::ok(id, result)).unwrap()
}

fn list_result() -> Value {
    json!({
        "tools": [{
            "annotations": {
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false,
                "readOnlyHint": true
            },
            "description": "Synthetic counting tool",
            "inputSchema": {
                "additionalProperties": false,
                "properties": {},
                "type": "object"
            },
            "name": "counting"
        }]
    })
}

#[tokio::test]
async fn acknowledges_valid_id_absent_cancellation_without_effects() {
    let harness = Harness::new().await;
    let cases = [
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": "completed-999"}
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": 7, "reason": "synthetic completed request"}
        }),
    ];

    for body in cases {
        harness.assert_exchange(&body, 202, "", None).await;
        assert_eq!(harness.calls(), (0, 0));
    }
}

#[tokio::test]
async fn preserves_existing_methods_and_string_id_requests() {
    let harness = Harness::new().await;
    let initialized = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
        "params": {}
    });
    harness.assert_exchange(&initialized, 202, "", None).await;

    let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
    let ping_expected = ok(Some(json!(1)), json!({}));
    harness
        .assert_exchange(&ping, 200, &ping_expected, Some(&ping_expected))
        .await;

    let list = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"});
    let list_expected = ok(Some(json!(2)), list_result());
    harness
        .assert_exchange(&list, 200, &list_expected, Some(&list_expected))
        .await;

    let call = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "counting", "arguments": {}}
    });
    let call_expected = ok(
        Some(json!(3)),
        json!({
            "content": [{"text": "{\"ok\":true}", "type": "text"}],
            "isError": false
        }),
    );
    harness
        .assert_exchange(&call, 200, &call_expected, Some(&call_expected))
        .await;
    assert_eq!(harness.calls(), (1, 1));

    let string_id_request = json!({
        "jsonrpc": "2.0",
        "id": "message-1",
        "method": "notifications/cancelled",
        "params": {"requestId": "completed-999"}
    });
    let expected = method_not_found(Some(json!("message-1")));
    harness
        .assert_exchange(&string_id_request, 200, &expected, Some(&expected))
        .await;
    assert_eq!(harness.calls(), (1, 1));

    let null_id_ping = json!({"jsonrpc": "2.0", "id": null, "method": "ping"});
    let null_ping_expected = ok(None, json!({}));
    harness
        .assert_exchange(
            &null_id_ping,
            200,
            &null_ping_expected,
            Some(&null_ping_expected),
        )
        .await;
    assert_eq!(harness.calls(), (1, 1));
}

#[tokio::test]
async fn preserves_null_id_and_malformed_cancellation_behavior() {
    let harness = Harness::new().await;
    let cases = [
        json!({
            "jsonrpc": "2.0",
            "id": null,
            "method": "notifications/cancelled",
            "params": {"requestId": "completed-999"}
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {}
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": null}
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": true}
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": 1.5}
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled"
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": null
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": []
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": "completed-999", "reason": null}
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": "completed-999", "reason": 4}
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": "completed-999", "extra": true}
        }),
    ];

    for body in cases {
        let expected = method_not_found(None);
        harness
            .assert_exchange(&body, 200, &expected, Some(&expected))
            .await;
        assert_eq!(harness.calls(), (0, 0));
    }

    let wrong_version = json!({
        "jsonrpc": "1.0",
        "method": "notifications/cancelled",
        "params": {"requestId": "completed-999"}
    });
    let expected = error(None, -32600, "Invalid Request: jsonrpc must be '2.0'");
    harness
        .assert_exchange(&wrong_version, 200, &expected, Some(&expected))
        .await;

    let malformed = harness.post_raw("{\"jsonrpc\":").await;
    assert_eq!(malformed.0, 400);
    assert_eq!(
        malformed.1,
        "Failed to parse the request body as JSON: jsonrpc: EOF while parsing a value at line 1 column 11"
    );
    assert_eq!(harness.calls(), (0, 0));
}
