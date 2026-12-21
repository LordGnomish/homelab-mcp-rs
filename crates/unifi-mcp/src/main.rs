mod client;
mod tools;

use std::sync::Arc;

use mcp_core::protocol::ToolRegistry;
use mcp_core::server::{serve, ServerConfig};

const SERVICE_NAME: &str = "unifi-mcp";
const DEFAULT_PORT: u16 = 8765;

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

    let client = Arc::new(client::UniFiClient::from_env().unwrap_or_else(|e| {
        eprintln!("UniFi client error: {e}");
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

    use axum::routing::{get, put};
    use axum::{Json, Router};
    use mcp_core::protocol::ToolRegistry;
    use serde_json::json;

    use crate::client::UniFiClient;
    use crate::tools;

    async fn spawn_mock_unifi() -> String {
        let app = Router::new()
            .route(
                "/proxy/network/integration/v1/info",
                get(|| async { Json(json!({ "applicationVersion": "11.1.0" })) }),
            )
            .route(
                "/proxy/network/integration/v1/sites",
                get(|| async { Json(json!({ "data": [{ "id": "site-default-001", "name": "Default" }] })) }),
            )
            .route(
                "/proxy/network/integration/v1/sites/site-default-001/firewall/policies/sys-1",
                get(|| async {
                    Json(json!({
                        "id": "sys-1",
                        "name": "Block Invalid",
                        "metadata": { "origin": "SYSTEM_DEFINED" }
                    }))
                }),
            )
            .route(
                "/proxy/network/integration/v1/sites/site-default-001/firewall/policies/vpn-1",
                get(|| async {
                    Json(json!({
                        "id": "vpn-1",
                        "name": "Allow WireGuard Management",
                        "enabled": true,
                        "metadata": { "origin": "USER_DEFINED" }
                    }))
                })
                .put(|| async { Json(json!({ "id": "vpn-1", "enabled": false })) }),
            )
            .route(
                "/proxy/network/api/s/default/stat/device",
                get(|| async {
                    Json(json!({
                        "data": [{
                            "_id": "dev-001",
                            "name": "SW-CORE",
                            "mac": "00:11:22:33:44:55",
                            "port_table": [
                                { "port_idx": 1, "is_uplink": true },
                                { "port_idx": 2, "is_uplink": false }
                            ],
                            "port_overrides": []
                        }]
                    }))
                }),
            )
            .route(
                "/proxy/network/api/s/default/rest/device/dev-001",
                put(|| async { Json(json!({ "meta": { "rc": "ok" } })) }),
            )
            .route(
                "/proxy/network/api/s/default/rest/user",
                get(|| async {
                    Json(json!({
                        "data": [{ "_id": "usr-001", "mac": "aa:bb:cc:dd:ee:ff", "name": "lab-host" }]
                    }))
                }),
            )
            .route(
                "/proxy/network/api/s/default/rest/user/usr-001",
                put(|| async { Json(json!({ "meta": { "rc": "ok" } })) }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn registers_all_25_tools_and_enforces_safety_guards() {
        let base = spawn_mock_unifi().await;
        let client = Arc::new(UniFiClient::new_for_test(base, "example-unifi-key"));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        assert_eq!(reg.len(), 25);

        // SYSTEM_DEFINED firewall policy modification blocked
        let sys_err = reg
            .get("update_firewall_policy")
            .unwrap()
            .call(json!({ "policy_id": "sys-1", "enabled": false }))
            .await;
        assert!(sys_err.is_err());

        // Protected policy requires confirm_protected=true
        let prot_err = reg
            .get("update_firewall_policy")
            .unwrap()
            .call(json!({ "policy_id": "vpn-1", "enabled": false }))
            .await;
        assert!(prot_err.is_err());

        let prot_ok = reg
            .get("update_firewall_policy")
            .unwrap()
            .call(json!({ "policy_id": "vpn-1", "enabled": false, "confirm_protected": true }))
            .await;
        assert!(prot_ok.is_ok());

        // Uplink switch port requires confirm_uplink=true
        let uplink_err = reg
            .get("update_switch_port")
            .unwrap()
            .call(json!({ "device_name_or_mac": "SW-CORE", "port_idx": 1, "port_name": "test" }))
            .await;
        assert!(uplink_err.is_err());

        // Non-uplink port update succeeds
        let access_ok = reg
            .get("update_switch_port")
            .unwrap()
            .call(
                json!({ "device_name_or_mac": "SW-CORE", "port_idx": 2, "port_name": "server-01" }),
            )
            .await;
        assert!(access_ok.is_ok());

        // Fixed IP mutual exclusion & success
        assert!(reg
            .get("set_client_fixed_ip")
            .unwrap()
            .call(json!({ "mac_address": "aa:bb:cc:dd:ee:ff", "fixed_ip": "192.0.2.50", "clear": true }))
            .await
            .is_err());

        let fixed_ok = reg
            .get("set_client_fixed_ip")
            .unwrap()
            .call(json!({ "mac_address": "aa:bb:cc:dd:ee:ff", "fixed_ip": "192.0.2.50" }))
            .await;
        assert!(fixed_ok.is_ok());
    }
}
