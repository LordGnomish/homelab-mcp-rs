use std::sync::Arc;

use mcp_core::protocol::ToolRegistry;
use mcp_core::server::run_service;

use adguard_mcp::client;
use adguard_mcp::tools;

const SERVICE_NAME: &str = "adguard-mcp";
const DEFAULT_PORT: u16 = 8771;

#[tokio::main]
async fn main() {
    run_service(
        SERVICE_NAME,
        env!("CARGO_PKG_VERSION"),
        DEFAULT_PORT,
        || {
            let client = Arc::new(client::AdGuardClient::from_env()?);
            let mut registry = ToolRegistry::new();
            tools::register_all(&mut registry, Arc::clone(&client));
            Ok::<_, mcp_core::error::McpError>((registry, client))
        },
    )
    .await;
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::http::StatusCode;
    use axum::routing::{any, get, post};
    use axum::{Json, Router};
    use mcp_core::protocol::ToolRegistry;
    use serde_json::{json, Value};

    use adguard_mcp::client::AdGuardClient;
    use adguard_mcp::tools::{self, validate_rewrite_answer, validate_rewrite_domain};

    async fn spawn_mock_adguard() -> String {
        let app = Router::new()
            .route(
                "/control/status",
                get(|| async {
                    Json(json!({ "version": "v0.107.55", "protection_enabled": true }))
                }),
            )
            .route(
                "/control/stats",
                get(|| async {
                    Json(json!({ "num_dns_queries": 1000, "num_blocked_filtering": 250 }))
                }),
            )
            .route(
                "/control/querylog",
                get(|| async {
                    Json(json!({ "data": [{ "question": { "name": "example.com" } }] }))
                }),
            )
            .route(
                "/control/filtering/status",
                get(|| async {
                    Json(json!({ "enabled": true, "user_rules": ["||tracker.example^"] }))
                }),
            )
            .route(
                "/control/filtering/config",
                post(|Json(b): Json<Value>| async move { Json(json!({ "ok": true, "body": b })) }),
            )
            .route(
                "/control/blocked_services/get",
                get(|| async { Json(json!({ "ids": ["tiktok"] })) }),
            )
            .route(
                "/control/rewrite/list",
                get(|| async {
                    Json(json!([{ "domain": "app.example.com", "answer": "192.0.2.10" }]))
                }),
            )
            .route(
                "/control/rewrite/add",
                post(|Json(_b): Json<Value>| async { Json(json!({ "ok": true })) }),
            )
            .route(
                "/control/rewrite/delete",
                post(|Json(_b): Json<Value>| async { Json(json!({ "ok": true })) }),
            )
            .route(
                "/control/protection",
                post(|Json(b): Json<Value>| async move { Json(json!({ "ok": true, "body": b })) }),
            )
            .route(
                "/control/filtering/set_rules",
                post(|Json(_b): Json<Value>| async { Json(json!({ "ok": true })) }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    async fn spawn_error_adguard() -> String {
        let app = Router::new().route(
            "/control/status",
            get(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "upstream failure") }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[test]
    fn validates_rewrite_domains_and_answers() {
        assert!(validate_rewrite_domain("app.example.com").is_ok());
        assert!(validate_rewrite_domain("*.example.com").is_ok());
        assert!(validate_rewrite_domain("bad domain!").is_err());
        assert!(validate_rewrite_domain("").is_err());
        assert!(validate_rewrite_answer("192.0.2.10").is_ok());
        assert!(validate_rewrite_answer("2001:db8::1").is_ok());
        assert!(validate_rewrite_answer("target.example.com").is_ok());
        assert!(validate_rewrite_answer("http://evil.example").is_err());
    }

    #[tokio::test]
    async fn registers_all_11_tools_and_executes_read_tools() {
        let base = spawn_mock_adguard().await;
        let client = Arc::new(AdGuardClient::new_for_test(base));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        assert_eq!(reg.len(), 11);
        let ro_count = reg
            .list()
            .iter()
            .filter(|d| d.annotations.read_only_hint)
            .count();
        assert_eq!(ro_count, 6);

        let st = reg
            .get("get_status")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert_eq!(st["protection_enabled"], true);

        let stats = reg.get("get_stats").unwrap().call(json!({})).await.unwrap();
        assert_eq!(stats["num_dns_queries"], 1000);

        let qlog = reg
            .get("get_query_log")
            .unwrap()
            .call(json!({ "limit": 10 }))
            .await
            .unwrap();
        assert_eq!(qlog["data"][0]["question"]["name"], "example.com");

        let rewrites = reg
            .get("list_rewrites")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert_eq!(rewrites[0]["domain"], "app.example.com");
    }

    #[tokio::test]
    async fn write_tools_validate_inputs_and_execute_mutations() {
        let base = spawn_mock_adguard().await;
        let client = Arc::new(AdGuardClient::new_for_test(base));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        let add = reg
            .get("add_rewrite")
            .unwrap()
            .call(json!({ "domain": "nas.example.com", "answer": "192.0.2.50" }))
            .await
            .unwrap();
        assert_eq!(add["ok"], true);

        let del = reg
            .get("delete_rewrite")
            .unwrap()
            .call(json!({ "domain": "nas.example.com", "answer": "192.0.2.50" }))
            .await
            .unwrap();
        assert_eq!(del["ok"], true);

        let prot = reg
            .get("toggle_protection")
            .unwrap()
            .call(json!({ "enabled": false, "duration_minutes": 10 }))
            .await
            .unwrap();
        assert_eq!(prot["ok"], true);

        let filt = reg
            .get("toggle_filtering")
            .unwrap()
            .call(json!({ "enabled": true }))
            .await
            .unwrap();
        assert_eq!(filt["ok"], true);

        let rule = reg
            .get("add_custom_rule")
            .unwrap()
            .call(json!({ "rule": "||ads.example.com^" }))
            .await
            .unwrap();
        assert_eq!(rule["total_rules"], 2);

        // Invalid rewrite domain/answer rejected
        assert!(reg
            .get("add_rewrite")
            .unwrap()
            .call(json!({ "domain": "bad domain!", "answer": "192.0.2.50" }))
            .await
            .is_err());
        assert!(reg
            .get("delete_rewrite")
            .unwrap()
            .call(json!({ "domain": "ok.example.com", "answer": "http://bad" }))
            .await
            .is_err());

        // Control chars in custom rule rejected
        assert!(reg
            .get("add_custom_rule")
            .unwrap()
            .call(json!({ "rule": "||ads.example.com^\n@@||evil.com^" }))
            .await
            .is_err());

        // Non-boolean enabled rejected
        assert!(reg
            .get("toggle_protection")
            .unwrap()
            .call(json!({ "enabled": "yes" }))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn upstream_http_errors_surface_cleanly() {
        let base = spawn_error_adguard().await;
        let client = Arc::new(AdGuardClient::new_for_test(base));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        assert!(reg
            .get("get_status")
            .unwrap()
            .call(json!({}))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn all_tools_reject_unknown_field_with_zero_upstream_calls() {
        let (base, _port, hits) = mcp_core::test_support::spawn_counting_tcp_upstream().await;
        let client = Arc::new(AdGuardClient::new_for_test(base));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        mcp_core::test_support::assert_all_tools_enforce_schema(crate::SERVICE_NAME, &reg, &hits)
            .await;
    }

    async fn spawn_secret_mock_adguard() -> String {
        let app = Router::new().fallback(any(|uri: axum::http::Uri| async move {
            let mut body = if uri.path().contains("rewrite/list") {
                json!([{ "domain": "app.example.com", "answer": "192.0.2.10" }])
            } else {
                json!({
                    "version": "v0.107.55",
                    "protection_enabled": true,
                    "num_dns_queries": 1000,
                    "data": [{ "question": { "name": "example.com" } }],
                    "enabled": true,
                    "user_rules": ["||tracker.example^"],
                    "ids": ["tiktok"]
                })
            };
            mcp_core::test_support::inject_r5_secret_fields(&mut body);
            Json(body)
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn read_tools_keep_upstream_secrets_out_of_answers() {
        let base = spawn_secret_mock_adguard().await;
        let client = Arc::new(AdGuardClient::new_for_test(base));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        mcp_core::test_support::assert_read_tools_hide_secret_marker(
            &reg,
            &[
                ("get_status", json!({})),
                ("get_stats", json!({})),
                ("get_query_log", json!({})),
                ("get_filtering_status", json!({})),
                ("list_rewrites", json!({})),
                ("get_blocked_services", json!({})),
            ],
        )
        .await;
    }
}
