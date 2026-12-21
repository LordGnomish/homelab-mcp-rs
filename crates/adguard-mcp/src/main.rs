mod client;
mod tools;

use std::sync::Arc;

use mcp_core::protocol::ToolRegistry;
use mcp_core::server::{serve, ServerConfig};

const SERVICE_NAME: &str = "adguard-mcp";
const DEFAULT_PORT: u16 = 8771;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .json()
        .init();

    let config = ServerConfig::from_env(SERVICE_NAME, env!("CARGO_PKG_VERSION"), DEFAULT_PORT)
        .unwrap_or_else(|e| {
            eprintln!("Configuration error: {e}");
            std::process::exit(1);
        });

    let client = Arc::new(client::AdGuardClient::from_env().unwrap_or_else(|e| {
        eprintln!("AdGuard Home client error: {e}");
        std::process::exit(1);
    }));

    let mut registry = ToolRegistry::new();
    tools::register_all(&mut registry, Arc::clone(&client));

    if let Err(e) = serve(config, registry, client).await {
        eprintln!("Server error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::routing::{get, post};
    use axum::{Json, Router};
    use mcp_core::protocol::ToolRegistry;
    use serde_json::{json, Value};

    use crate::client::AdGuardClient;
    use crate::tools::{self, validate_rewrite_answer, validate_rewrite_domain};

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
                "/control/filtering/status",
                get(|| async {
                    Json(json!({ "enabled": true, "user_rules": ["||tracker.example^"] }))
                }),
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
                post(|Json(_b): Json<Value>| async { Json(json!({ "ok": true })) }),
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

    #[test]
    fn validates_rewrite_domains_and_answers() {
        assert!(validate_rewrite_domain("app.example.com").is_ok());
        assert!(validate_rewrite_domain("*.example.com").is_ok());
        assert!(validate_rewrite_domain("bad domain!").is_err());
        assert!(validate_rewrite_answer("192.0.2.10").is_ok());
        assert!(validate_rewrite_answer("2001:db8::1").is_ok());
        assert!(validate_rewrite_answer("target.example.com").is_ok());
        assert!(validate_rewrite_answer("http://evil.example").is_err());
    }

    #[tokio::test]
    async fn registers_all_11_tools_and_executes_read_write() {
        let base = spawn_mock_adguard().await;
        let client = Arc::new(AdGuardClient::new_for_test(base, "admin", "example-pass"));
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

        let add = reg
            .get("add_rewrite")
            .unwrap()
            .call(json!({ "domain": "nas.example.com", "answer": "192.0.2.50" }))
            .await
            .unwrap();
        assert_eq!(add["ok"], true);

        let rule = reg
            .get("add_custom_rule")
            .unwrap()
            .call(json!({ "rule": "||ads.example.com^" }))
            .await
            .unwrap();
        assert_eq!(rule["total_rules"], 2);

        // Control chars in custom rule rejected
        assert!(reg
            .get("add_custom_rule")
            .unwrap()
            .call(json!({ "rule": "||ads.example.com^\n@@||evil.com^" }))
            .await
            .is_err());
    }
}
