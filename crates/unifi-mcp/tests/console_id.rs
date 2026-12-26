use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::http::{Method, Uri};
use axum::{Json, Router};
use mcp_core::protocol::{JsonRpcRequest, JsonRpcResponse, ToolRegistry};
use mcp_core::test_support::{checked, serve};
use serde_json::{json, Value};
use unifi_mcp::client::UniFiClient;
use unifi_mcp::tools;

const OPENAPI: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/openapi/network-11.1.65.json");

type Receipt = (String, String, String);

async fn spawn_mock() -> (String, Arc<Mutex<Vec<Receipt>>>) {
    let receipts = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&receipts);
    let app = Router::new().fallback(move |method: Method, uri: Uri, body: Bytes| {
        let log = Arc::clone(&log);
        async move {
            log.lock().unwrap().push((
                method.to_string(),
                uri.to_string(),
                String::from_utf8_lossy(&body).to_string(),
            ));
            match uri.path() {
                "/proxy/network/integration/v1/sites" => Json(json!({
                    "count": 1,
                    "data": [{
                        "id": "site-default-001",
                        "name": "Default",
                        "internalReference": "default"
                    }],
                    "limit": 100,
                    "offset": 0,
                    "totalCount": 1
                })),
                "/proxy/network/integration/v1/info" => {
                    Json(json!({ "applicationVersion": "11.1.65" }))
                }
                _ => panic!("unexpected upstream request: {method} {uri}"),
            }
        }
    });
    (serve(checked(OPENAPI, app)).await, receipts)
}

fn registry(base: String) -> ToolRegistry {
    let client = Arc::new(UniFiClient::new_for_test(base, "example-unifi-key"));
    let mut reg = ToolRegistry::new();
    tools::register_all(&mut reg, client);
    reg
}

async fn call_list_sites(reg: &ToolRegistry, arguments: Value) -> JsonRpcResponse {
    reg.dispatch(
        "unifi-mcp",
        "0.1.0",
        JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "tools/call".to_string(),
            params: Some(json!({ "name": "list_sites", "arguments": arguments })),
        },
    )
    .await
    .expect("list_sites response")
}

#[tokio::test]
async fn list_sites_without_console_id_preserves_response_and_gets() {
    let (base, receipts) = spawn_mock().await;
    let response = call_list_sites(&registry(base), json!({})).await;
    let result = response.result.expect("successful list_sites result");
    assert_eq!(result["isError"], false);
    assert_eq!(result["content"].as_array().unwrap().len(), 1);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(text).unwrap(),
        json!({
            "applicationVersion": "11.1.65",
            "sites": [{
                "id": "site-default-001",
                "name": "Default",
                "internalReference": "default"
            }]
        })
    );

    let mut receipts = receipts.lock().unwrap().clone();
    receipts.sort();
    assert_eq!(
        receipts,
        [
            (
                "GET".to_string(),
                "/proxy/network/integration/v1/info".to_string(),
                String::new(),
            ),
            (
                "GET".to_string(),
                "/proxy/network/integration/v1/sites".to_string(),
                String::new(),
            ),
        ]
    );
}

#[tokio::test]
async fn list_sites_rejects_console_id_before_any_upstream_request() {
    for console_id in ["console-001", "", "../other"] {
        let (base, receipts) = spawn_mock().await;
        let response = call_list_sites(&registry(base), json!({ "console_id": console_id })).await;
        assert!(
            response.error.is_some(),
            "console_id {console_id:?} was accepted: {:?}",
            response.result
        );
        let error = response.error.unwrap();
        assert_eq!(error.code, -32602);
        assert!(error.message.contains("console_id"), "{}", error.message);
        assert!(
            receipts.lock().unwrap().is_empty(),
            "console_id {console_id:?} reached the upstream"
        );
    }
}
