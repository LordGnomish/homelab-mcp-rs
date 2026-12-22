mod client;
mod tools;

use std::sync::Arc;

use mcp_core::protocol::ToolRegistry;
use mcp_core::server::run_service;

const SERVICE_NAME: &str = "proxmox-mcp";
const DEFAULT_PORT: u16 = 8769;

#[tokio::main]
async fn main() {
    run_service(
        SERVICE_NAME,
        env!("CARGO_PKG_VERSION"),
        DEFAULT_PORT,
        || {
            let client = Arc::new(client::ProxmoxClient::from_env()?);
            let mut registry = ToolRegistry::new();
            tools::register_all(&mut registry, Arc::clone(&client));
            Ok::<_, mcp_core::error::McpError>((registry, client))
        },
    )
    .await;
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use axum::http::StatusCode;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use mcp_core::audit::AuditLogger;
    use mcp_core::protocol::ToolRegistry;
    use serde_json::{json, Value};

    use crate::client::ProxmoxClient;
    use crate::tools;
    use crate::SERVICE_NAME;

    fn test_audit_path(label: &str) -> PathBuf {
        let audit_dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-audit");
        std::fs::create_dir_all(&audit_dir).unwrap();
        let path = audit_dir.join(format!("proxmox-mcp-{label}-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path
    }

    fn read_audit_events(path: &PathBuf) -> Vec<Value> {
        let content = std::fs::read_to_string(path).unwrap_or_default();
        content
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    async fn spawn_mock_pve() -> String {
        let app = Router::new()
            .route(
                "/api2/json/version",
                get(|| async { Json(json!({ "data": { "version": "9.3-1", "release": "9.3" } })) }),
            )
            .route(
                "/api2/json/cluster/status",
                get(|| async {
                    Json(json!({ "data": [{ "type": "node", "name": "pve01", "online": 1 }] }))
                }),
            )
            .route(
                "/api2/json/nodes",
                get(|| async {
                    Json(json!({ "data": [{ "node": "pve01", "status": "online" }] }))
                }),
            )
            .route(
                "/api2/json/nodes/pve01/qemu",
                get(|| async {
                    Json(json!({ "data": [{ "vmid": 100, "name": "haos", "status": "running" }] }))
                }),
            )
            .route(
                "/api2/json/nodes/pve01/lxc",
                get(|| async {
                    Json(json!({ "data": [{ "vmid": 104, "name": "mcp-hub", "status": "running" }] }))
                }),
            )
            .route(
                "/api2/json/nodes/pve01/qemu/100/config",
                get(|| async { Json(json!({ "data": { "cores": 4, "memory": 4096 } })) }),
            )
            .route(
                "/api2/json/nodes/pve01/qemu/100/snapshot",
                get(|| async {
                    Json(json!({ "data": [{ "name": "snap1", "description": "pre-upgrade" }] }))
                })
                .post(|| async {
                    Json(json!({ "data": "UPID:pve01:00001234:00005678:65F00002:qmsnapshot:100:root@pam:" }))
                }),
            )
            .route(
                "/api2/json/nodes/pve01/storage",
                get(|| async {
                    Json(json!({ "data": [{ "storage": "local-zfs", "type": "zfspool" }] }))
                }),
            )
            .route(
                "/api2/json/nodes/pve01/tasks/UPID%3Apve01%3A00001234%3A00005678%3A65F00000%3Aqmstart%3A100%3Aroot%40pam%3A/status",
                get(|| async {
                    Json(json!({ "data": { "status": "stopped", "exitstatus": "OK" } }))
                }),
            )
            .route(
                "/api2/json/nodes/pve01/qemu/100/status/start",
                post(|| async {
                    Json(json!({ "data": "UPID:pve01:00001234:00005678:65F00000:qmstart:100:root@pam:" }))
                }),
            )
            .route(
                "/api2/json/nodes/pve01/lxc/104/status/reboot",
                post(|| async {
                    Json(json!({ "data": "UPID:pve01:00001234:00005678:65F00003:vzreboot:104:root@pam:" }))
                }),
            )
            .route(
                "/api2/json/nodes/pve01/qemu/100/snapshot/snap1/rollback",
                post(|| async {
                    Json(json!({ "data": "UPID:pve01:00001234:00005678:65F00001:qmrollback:100:root@pam:" }))
                }),
            )
            .route(
                "/api2/json/nodes/errnode/qemu",
                get(|| async { (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "errors": "pve error" }))) }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn registers_all_20_tools_with_expected_annotations() {
        let base = spawn_mock_pve().await;
        let client = Arc::new(ProxmoxClient::new_for_test(
            base,
            "mcp@pve!test",
            "00000000-0000-0000-0000-000000000000",
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        assert_eq!(reg.len(), 20);
        let ro_count = reg
            .list()
            .iter()
            .filter(|d| d.annotations.read_only_hint)
            .count();
        assert_eq!(ro_count, 16);
    }

    #[tokio::test]
    async fn read_tools_execute_and_propagate_upstream_errors() {
        let base = spawn_mock_pve().await;
        let client = Arc::new(ProxmoxClient::new_for_test(
            base,
            "mcp@pve!test",
            "00000000-0000-0000-0000-000000000000",
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        let cluster = reg
            .get("proxmox_get_cluster_status")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert_eq!(cluster["version"]["version"], "9.3-1");

        let vms = reg
            .get("proxmox_list_vms")
            .unwrap()
            .call(json!({ "node": "pve01" }))
            .await
            .unwrap();
        assert_eq!(vms[0]["vmid"], 100);

        let lxcs = reg
            .get("proxmox_list_containers")
            .unwrap()
            .call(json!({ "node": "pve01" }))
            .await
            .unwrap();
        assert_eq!(lxcs[0]["vmid"], 104);

        let cfg = reg
            .get("proxmox_get_vm_config")
            .unwrap()
            .call(json!({ "node": "pve01", "vmid": 100 }))
            .await
            .unwrap();
        assert_eq!(cfg["cores"], 4);

        let snaps = reg
            .get("proxmox_list_snapshots")
            .unwrap()
            .call(json!({ "node": "pve01", "guest_type": "qemu", "vmid": 100 }))
            .await
            .unwrap();
        assert_eq!(snaps[0]["name"], "snap1");

        let task = reg
            .get("proxmox_get_task_status")
            .unwrap()
            .call(json!({
                "node": "pve01",
                "upid": "UPID:pve01:00001234:00005678:65F00000:qmstart:100:root@pam:"
            }))
            .await
            .unwrap();
        assert_eq!(task["exitstatus"], "OK");

        // Upstream 500 error is surfaced cleanly
        assert!(reg
            .get("proxmox_list_vms")
            .unwrap()
            .call(json!({ "node": "errnode" }))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn validates_node_vmid_guest_type_snapname_timeout_and_paths() {
        let base = spawn_mock_pve().await;
        let client = Arc::new(ProxmoxClient::new_for_test(
            base,
            "mcp@pve!test",
            "00000000-0000-0000-0000-000000000000",
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        // Bad node name
        assert!(reg
            .get("proxmox_list_vms")
            .unwrap()
            .call(json!({ "node": "../bad" }))
            .await
            .is_err());
        // Bad vmid (< 100)
        assert!(reg
            .get("proxmox_get_vm_config")
            .unwrap()
            .call(json!({ "node": "pve01", "vmid": 50 }))
            .await
            .is_err());
        // Bad guest_type
        assert!(reg
            .get("proxmox_list_snapshots")
            .unwrap()
            .call(json!({
                "node": "pve01", "guest_type": "docker", "vmid": 100
            }))
            .await
            .is_err());
        // Bad action
        assert!(reg
            .get("proxmox_vm_power")
            .unwrap()
            .call(json!({
                "node": "pve01", "vmid": 100, "action": "destroy"
            }))
            .await
            .is_err());
        // Bad timeout
        assert!(reg
            .get("proxmox_vm_power")
            .unwrap()
            .call(json!({
                "node": "pve01", "vmid": 100, "action": "start", "timeout": 9999
            }))
            .await
            .is_err());
        // Bad snapname
        assert!(reg
            .get("proxmox_create_snapshot")
            .unwrap()
            .call(json!({
                "node": "pve01", "guest_type": "qemu", "vmid": 100, "snapname": "bad snap!"
            }))
            .await
            .is_err());
        // Bad upid
        assert!(reg
            .get("proxmox_get_task_status")
            .unwrap()
            .call(json!({
                "node": "pve01", "upid": "not-a-upid"
            }))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn power_snapshot_and_rollback_controls_emit_audit_logs() {
        let base = spawn_mock_pve().await;
        let audit_path = test_audit_path("controls");
        let audit = AuditLogger::with_file(SERVICE_NAME, audit_path.clone());
        let client = Arc::new(ProxmoxClient::new_for_test_with_audit(
            base,
            "mcp@pve!test",
            "00000000-0000-0000-0000-000000000000",
            audit,
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        let vm_start = reg
            .get("proxmox_vm_power")
            .unwrap()
            .call(json!({ "node": "pve01", "vmid": 100, "action": "start" }))
            .await
            .unwrap();
        assert_eq!(vm_start["status"], "submitted");

        let ct_reboot = reg
            .get("proxmox_container_power")
            .unwrap()
            .call(json!({ "node": "pve01", "vmid": 104, "action": "reboot" }))
            .await
            .unwrap();
        assert_eq!(ct_reboot["status"], "submitted");

        let snap = reg
            .get("proxmox_create_snapshot")
            .unwrap()
            .call(json!({
                "node": "pve01",
                "guest_type": "qemu",
                "vmid": 100,
                "snapname": "pre_patch_1",
                "description": "Before kernel patch"
            }))
            .await
            .unwrap();
        assert_eq!(snap["status"], "submitted");

        // Rollback blocked when confirm=false
        assert!(reg
            .get("proxmox_rollback_snapshot")
            .unwrap()
            .call(json!({
                "node": "pve01",
                "guest_type": "qemu",
                "vmid": 100,
                "snapname": "snap1",
                "confirm": false
            }))
            .await
            .is_err());

        // Rollback succeeds when confirm=true
        let rb = reg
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
        assert_eq!(rb["status"], "submitted");

        let events = read_audit_events(&audit_path);
        assert!(events
            .iter()
            .any(|e| e["tool"] == "proxmox_vm_power" && e["outcome"] == "ok"));
        assert!(events
            .iter()
            .any(|e| e["tool"] == "proxmox_container_power" && e["outcome"] == "ok"));
        assert!(events
            .iter()
            .any(|e| e["tool"] == "proxmox_create_snapshot" && e["outcome"] == "ok"));
        assert!(events
            .iter()
            .any(|e| e["tool"] == "proxmox_rollback_snapshot" && e["outcome"] == "ok"));
        assert!(events
            .iter()
            .any(|e| e["tool"] == "proxmox_rollback_snapshot" && e["outcome"] == "blocked"));
        let _ = std::fs::remove_file(&audit_path);
    }
}
