mod client;
mod tools;

use std::sync::Arc;

use mcp_core::protocol::ToolRegistry;
use mcp_core::server::{serve, ServerConfig};

const SERVICE_NAME: &str = "proxmox-mcp";
const DEFAULT_PORT: u16 = 8769;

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

    let client = Arc::new(client::ProxmoxClient::from_env().unwrap_or_else(|e| {
        eprintln!("Proxmox client error: {e}");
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
    use serde_json::json;

    use crate::client::ProxmoxClient;
    use crate::tools;

    async fn spawn_mock_pve() -> String {
        let app = Router::new()
            .route(
                "/api2/json/version",
                get(|| async { Json(json!({ "data": { "version": "9.3-1", "release": "9.3" } })) }),
            )
            .route(
                "/api2/json/cluster/status",
                get(|| async { Json(json!({ "data": [{ "type": "node", "name": "pve01", "online": 1 }] })) }),
            )
            .route(
                "/api2/json/nodes",
                get(|| async { Json(json!({ "data": [{ "node": "pve01", "status": "online" }] })) }),
            )
            .route(
                "/api2/json/nodes/pve01/qemu/100/status/start",
                post(|| async {
                    Json(json!({ "data": "UPID:pve01:00001234:00005678:65F00000:qmstart:100:root@pam:" }))
                }),
            )
            .route(
                "/api2/json/nodes/pve01/qemu/100/snapshot/snap1/rollback",
                post(|| async {
                    Json(json!({ "data": "UPID:pve01:00001234:00005678:65F00001:qmrollback:100:root@pam:" }))
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn registers_all_20_tools_and_executes_flows() {
        let base = spawn_mock_pve().await;
        let client = Arc::new(ProxmoxClient::new_for_test(
            base,
            "mcp@pve!test",
            "00000000-0000-0000-0000-000000000000",
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        assert_eq!(reg.len(), 20);

        // Read-only cluster status
        let cluster = reg
            .get("proxmox_get_cluster_status")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert_eq!(cluster["version"]["version"], "9.3-1");

        // Validation rejects bad node name
        let bad = reg
            .get("proxmox_list_vms")
            .unwrap()
            .call(json!({ "node": "../bad" }))
            .await;
        assert!(bad.is_err());

        // Audited power action succeeds
        let start = reg
            .get("proxmox_vm_power")
            .unwrap()
            .call(json!({ "node": "pve01", "vmid": 100, "action": "start" }))
            .await
            .unwrap();
        assert_eq!(start["status"], "submitted");

        // Rollback blocked when confirm=false
        let blocked = reg
            .get("proxmox_rollback_snapshot")
            .unwrap()
            .call(json!({
                "node": "pve01",
                "guest_type": "qemu",
                "vmid": 100,
                "snapname": "snap1",
                "confirm": false
            }))
            .await;
        assert!(blocked.is_err());

        // Rollback succeeds when confirm=true
        let ok = reg
            .get("proxmox_rollback_snapshot")
            .unwrap()
            .call(json!({
                "node": "pve01",
                "guest_type": "qemu",
                "vmid": 100,
                "snapname": "snap1",
                "confirm": true
            }))
            .await
            .unwrap();
        assert_eq!(ok["status"], "submitted");
    }
}
