use std::sync::Arc;

use mcp_core::protocol::ToolRegistry;
use mcp_core::server::run_service;

use proxmox_mcp::client;
use proxmox_mcp::tools;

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
    use axum::middleware::from_fn;
    use axum::routing::{delete, get, post};
    use axum::{Json, Router};
    use mcp_core::audit::AuditLogger;
    use mcp_core::protocol::ToolRegistry;
    use mcp_core::server::HealthProbe;
    use mcp_core::test_support::{
        assert_answers, assert_broken_answers, assert_every_part_is_checked, assert_health,
        BrokenUpstream, MarkedUpstream, R5_SECRET_MARKER as MARKER,
    };
    use serde_json::{json, Value};

    use crate::SERVICE_NAME;
    use proxmox_mcp::client::ProxmoxClient;
    use proxmox_mcp::tools;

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
                "/api2/json/nodes/pve01/lxc/104/config",
                get(|| async {
                    Json(json!({ "data": { "hostname": "mcp-hub", "cores": 2, "memory": 2048, "unprivileged": 1 } }))
                }),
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
                "/api2/json/nodes/pve01/qemu/100/snapshot/snap1",
                delete(|| async {
                    Json(json!({ "data": "UPID:pve01:00001234:00005678:65F00004:qmdelsnapshot:100:root@pam:" }))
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
                "/api2/json/nodes/pve01/tasks/UPID%3Apve01%3A00001234%3A00005678%3A65F00000%3Aqmstart%3A100%3Aroot%40pam%3A/log",
                get(|| async {
                    Json(json!({ "data": [{ "n": 1, "t": "TASK OK" }] }))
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
            )
            .layer(from_fn(|req, next| async move {
                // Extract of Proxmox VE 9.3.1 apidoc.js, fetched 2026-12-24.
                mcp_core::test_support::check_published("proxmox", "/api2/json", &[], req, next).await
            }));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn registers_all_23_tools_with_expected_annotations() {
        let base = spawn_mock_pve().await;
        let client = Arc::new(ProxmoxClient::new_for_test(
            base,
            "mcp@pve!test",
            "00000000-0000-0000-0000-000000000000",
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        assert_eq!(reg.len(), 23);
        let ro_count = reg
            .list()
            .iter()
            .filter(|d| d.annotations.read_only_hint)
            .count();
        assert_eq!(ro_count, 18);
    }

    #[tokio::test]
    async fn read_only_mode_lists_only_read_tools() {
        let base = spawn_mock_pve().await;
        let client = Arc::new(ProxmoxClient::new_for_test_read_only(
            base,
            "mcp@pve!test",
            "00000000-0000-0000-0000-000000000000",
            true,
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, Arc::clone(&client));
        reg.set_read_only(true);

        assert_eq!(reg.len(), 18);
        assert!(reg.list().iter().all(|d| d.annotations.read_only_hint));
        assert!(reg.get("proxmox_vm_power").is_none());
        assert!(reg.get("proxmox_delete_snapshot").is_none());

        // Second check: the client refuses the write even if it is called directly
        let path = "/nodes/pve01/qemu/100/status/start";
        let direct = client.audited_post("t", "t", "t", path, None, json!({}), json!({}));
        assert!(matches!(
            direct.await,
            Err(mcp_core::error::McpError::Forbidden(_))
        ));
    }

    #[tokio::test]
    async fn health_probe_reports_upstream_connectivity() {
        let base = spawn_mock_pve().await;
        let client = ProxmoxClient::new_for_test(
            base,
            "mcp@pve!test",
            "00000000-0000-0000-0000-000000000000",
        );
        assert_eq!(client.check().await, (true, true));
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

        let lxc_cfg = reg
            .get("proxmox_get_container_config")
            .unwrap()
            .call(json!({ "node": "pve01", "vmid": 104 }))
            .await
            .unwrap();
        assert_eq!(lxc_cfg["hostname"], "mcp-hub");
        assert_eq!(lxc_cfg["unprivileged"], 1);

        let snaps = reg
            .get("proxmox_list_snapshots")
            .unwrap()
            .call(json!({ "node": "pve01", "guest_type": "qemu", "vmid": 100 }))
            .await
            .unwrap();
        assert_eq!(snaps[0]["name"], "snap1");

        let upid = "UPID:pve01:00001234:00005678:65F00000:qmstart:100:root@pam:";
        let task = reg
            .get("proxmox_get_task_status")
            .unwrap()
            .call(json!({ "node": "pve01", "upid": upid }))
            .await
            .unwrap();
        assert_eq!(task["exitstatus"], "OK");

        let task_log = reg
            .get("proxmox_get_task_log")
            .unwrap()
            .call(json!({ "node": "pve01", "upid": upid, "start": 0, "limit": 50 }))
            .await
            .unwrap();
        assert_eq!(task_log[0]["t"], "TASK OK");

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
        assert!(reg
            .get("proxmox_get_container_config")
            .unwrap()
            .call(json!({ "node": "pve01", "vmid": 99 }))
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
        assert!(reg
            .get("proxmox_delete_snapshot")
            .unwrap()
            .call(json!({
                "node": "pve01", "guest_type": "qemu", "vmid": 100, "snapname": "../etc", "confirm": true
            }))
            .await
            .is_err());
        // Bad upid & task log bounds
        assert!(reg
            .get("proxmox_get_task_status")
            .unwrap()
            .call(json!({
                "node": "pve01", "upid": "not-a-upid"
            }))
            .await
            .is_err());
        let valid_upid = "UPID:pve01:00001234:00005678:65F00000:qmstart:100:root@pam:";
        assert!(reg
            .get("proxmox_get_task_log")
            .unwrap()
            .call(json!({ "node": "pve01", "upid": valid_upid, "start": -1 }))
            .await
            .is_err());
        assert!(reg
            .get("proxmox_get_task_log")
            .unwrap()
            .call(json!({ "node": "pve01", "upid": valid_upid, "limit": 501 }))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn power_snapshot_rollback_and_delete_controls_emit_audit_logs() {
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

        // Delete snapshot blocked when confirm=false
        assert!(reg
            .get("proxmox_delete_snapshot")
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

        // Delete snapshot succeeds when confirm=true
        let del = reg
            .get("proxmox_delete_snapshot")
            .unwrap()
            .call(json!({
                "node": "pve01",
                "guest_type": "qemu",
                "vmid": 100,
                "snapname": "snap1",
                "force": true,
                "confirm": true
            }))
            .await
            .unwrap();
        assert_eq!(del["status"], "submitted");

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
        assert!(events
            .iter()
            .any(|e| e["tool"] == "proxmox_delete_snapshot" && e["outcome"] == "ok"));
        assert!(events
            .iter()
            .any(|e| e["tool"] == "proxmox_delete_snapshot" && e["outcome"] == "blocked"));
        let _ = std::fs::remove_file(&audit_path);
    }

    #[tokio::test]
    async fn all_tools_reject_unknown_field_with_zero_upstream_calls() {
        let (base, _port, hits) = mcp_core::test_support::spawn_counting_tcp_upstream().await;
        let client = Arc::new(ProxmoxClient::new_for_test(
            base,
            "mcp@pve!test",
            "00000000-0000-0000-0000-000000000000",
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        mcp_core::test_support::assert_all_tools_enforce_schema(crate::SERVICE_NAME, &reg, &hits)
            .await;
    }

    fn marked_answer(path: &str) -> Value {
        const UPID: &str = "UPID:pve01:00001234:00005678:65F00000:qmstart:100:root@pam:";
        let path = path.trim_start_matches("/api2/json");
        let data = match path.trim_start_matches("/nodes/pve01") {
            "/version" => json!({ "version": "9.1.1", "release": "9.1", "repoid": "abcdef12" }),
            "/cluster/status" => {
                json!([{ "type": "node", "name": "pve01", "online": 1, "ip": "192.0.2.10" }])
            }
            "/nodes" => json!([{ "node": "pve01", "status": "online", "maxmem": 64 }]),
            "/status" => json!({
                "uptime": 5, "loadavg": ["0.1", "0.2", "0.3"],
                "cpuinfo": { "model": "Example CPU", "cpus": 16 },
                "memory": { "total": 64, "used": 32 }, "rootfs": { "total": 10, "avail": 6 },
                "current-kernel": { "release": "6.14" }
            }),
            "/qemu" => json!([{ "vmid": 100, "name": "nas", "status": "running", "tags": "home" }]),
            "/lxc" => json!([{ "vmid": 104, "name": "hub", "status": "running", "maxswap": 2 }]),
            "/qemu/100/status/current" => json!({
                "vmid": 100, "status": "running", "qmpstatus": "paused", "lock": "backup",
                "template": 1, "tags": "home", "ha": { "managed": 1, "state": "started" }
            }),
            "/lxc/104/status/current" => {
                json!({ "vmid": 104, "status": "running", "swap": 1, "maxswap": 2 })
            }
            "/qemu/100/config" => json!({
                "name": "nas", "cores": 4, "startup": "order=1", "lock": "backup", "parent": "before-update",
                "cpulimit": 2, "template": 1, "description": format!("Login: me\nPassword: {MARKER}"),
                "net0": "virtio=BC:24:11:00:00:01", "net4": "virtio=BC:24:11:00:00:05",
                "scsi0": "tank:vm-100-disk-0", "scsi12": "tank:vm-100-disk-12", "virtio2": "tank:vm-100-disk-2",
                "sata1": "tank:vm-100-disk-3", "unused0": "tank:vm-100-disk-4", "ipconfig1": "ip=dhcp",
                "hostpci0": "0000:01:00.0", "usb0": "host=10c4:ea60",
                "args": format!("-object secret,data={MARKER}"),
                "cicustom": format!("user=local:snippets/{MARKER}.yml"),
                "cipassword": MARKER, "sshkeys": MARKER, "hookscript": MARKER
            }),
            "/lxc/104/config" => json!({
                "hostname": "hub", "unprivileged": 1, "lock": "backup", "parent": "before-update",
                "description": format!("https://192.0.2.7/ API key: {MARKER}"),
                "net4": "name=eth4", "mp0": "/tank/a,mp=/a", "mp9": "/tank/b,mp=/b", "dev0": "/dev/ttyUSB0",
                "env": format!("DB={MARKER}"), "entrypoint": MARKER, "hookscript": MARKER,
                "lxc": [["lxc.environment", MARKER]]
            }),
            "/storage" => json!([{ "storage": "tank", "type": "zfspool", "used_fraction": 0.3 }]),
            "/disks/zfs" => json!([{ "name": "tank", "health": "DEGRADED", "size": 1 }]),
            "/disks/zfs/tank" => json!({
                "name": "tank", "state": "DEGRADED",
                "children": [{ "name": "mirror-0", "children": [{ "name": "sda", "state": "FAULTED", "cksum": 9 }] }]
            }),
            "/disks/list" => {
                json!([{ "devpath": "/dev/sda", "wearout": 97, "health": "PASSED", "mounted": 1 }])
            }
            "/disks/smart" => json!({
                "health": "PASSED", "wearout": 97,
                "attributes": [{ "id": "5", "name": "Reallocated_Sector_Ct", "raw": "0", "threshold": 10 }]
            }),
            "/qemu/100/snapshot" => {
                json!([
                    { "name": "before-update", "snaptime": 1, "running": 1 },
                    { "name": "b", "description": format!("root password: {MARKER}") }
                ])
            }
            "/tasks" => json!([
                { "upid": UPID, "type": "qmstart", "status": "OK" },
                { "upid": UPID, "status": format!("command 'kvm -spice port=1,password={MARKER}' failed") }
            ]),
            path if path.ends_with("/log") => json!([
                { "n": 1, "t": format!("mount -o username=me,password={MARKER},vers=3.0") },
                { "n": 2, "t": "TASK OK" }
            ]),
            path if path.ends_with("/status") => json!({
                "upid": UPID, "status": "stopped", "exitstatus": format!("start failed: token={MARKER}")
            }),
            _ => panic!("no answer for {path}"),
        };
        json!({ "data": data })
    }

    #[tokio::test]
    async fn read_tools_show_their_fields_and_no_secret() {
        let upstream = MarkedUpstream::spawn_checked(
            marked_answer,
            &["children"],
            "proxmox",
            "/api2/json",
            &[],
        )
        .await;
        let client = Arc::new(ProxmoxClient::new_for_test(
            upstream.base.clone(),
            "mcp@pve!test",
            "00000000-0000-0000-0000-000000000000",
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        let upid = "UPID:pve01:00001234:00005678:65F00000:qmstart:100:root@pam:";
        assert_answers(
            &reg,
            &upstream,
            &[
                ("proxmox_get_cluster_status", json!({}), Some("/data")),
                ("proxmox_list_nodes", json!({}), Some("/data")),
                (
                    "proxmox_get_node_status",
                    json!({ "node": "pve01" }),
                    Some("/data"),
                ),
                (
                    "proxmox_list_vms",
                    json!({ "node": "pve01" }),
                    Some("/data"),
                ),
                (
                    "proxmox_get_vm_status",
                    json!({ "node": "pve01", "vmid": 100 }),
                    Some("/data"),
                ),
                (
                    "proxmox_get_vm_config",
                    json!({ "node": "pve01", "vmid": 100 }),
                    Some("/data"),
                ),
                (
                    "proxmox_list_containers",
                    json!({ "node": "pve01" }),
                    Some("/data"),
                ),
                (
                    "proxmox_get_container_status",
                    json!({ "node": "pve01", "vmid": 104 }),
                    Some("/data"),
                ),
                (
                    "proxmox_get_container_config",
                    json!({ "node": "pve01", "vmid": 104 }),
                    Some("/data"),
                ),
                (
                    "proxmox_list_storage",
                    json!({ "node": "pve01" }),
                    Some("/data"),
                ),
                (
                    "proxmox_list_zfs_pools",
                    json!({ "node": "pve01" }),
                    Some("/data"),
                ),
                (
                    "proxmox_get_zfs_pool_detail",
                    json!({ "node": "pve01", "pool": "tank" }),
                    Some("/data"),
                ),
                (
                    "proxmox_list_disks",
                    json!({ "node": "pve01" }),
                    Some("/data"),
                ),
                (
                    "proxmox_get_disk_smart",
                    json!({ "node": "pve01", "disk": "/dev/sda" }),
                    Some("/data"),
                ),
                (
                    "proxmox_list_snapshots",
                    json!({ "node": "pve01", "guest_type": "qemu", "vmid": 100 }),
                    Some("/data"),
                ),
                (
                    "proxmox_list_tasks",
                    json!({ "node": "pve01" }),
                    Some("/data"),
                ),
                (
                    "proxmox_get_task_status",
                    json!({ "node": "pve01", "upid": upid }),
                    Some("/data"),
                ),
                (
                    "proxmox_get_task_log",
                    json!({ "node": "pve01", "upid": upid }),
                    Some("/data"),
                ),
            ],
        )
        .await;
    }

    #[tokio::test]
    async fn every_part_of_an_answer_is_checked() {
        let registry = |base| {
            let secret = "00000000-0000-0000-0000-000000000000";
            let client = ProxmoxClient::new_for_test(base, "mcp@pve!test", secret);
            let mut reg = ToolRegistry::new();
            tools::register_all(&mut reg, Arc::new(client));
            reg
        };
        let good = json!({ "data": { "version": "8.2", "name": "lab" } });
        let tool = "proxmox_get_cluster_status";
        let parts = [(tool, "/cluster/status"), (tool, "/version")];
        assert_every_part_is_checked(registry, good, &parts).await;
    }

    #[tokio::test]
    async fn a_broken_answer_is_an_error_and_no_write_follows() {
        let upstream = BrokenUpstream::spawn().await;
        let client = Arc::new(ProxmoxClient::new_for_test(
            upstream.base.clone(),
            "mcp@pve!test",
            "00000000-0000-0000-0000-000000000000",
        ));
        assert_health(&*client, &upstream, &[]).await;
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        let snapshot = json!({
            "node": "pve01", "guest_type": "qemu", "vmid": 100, "snapname": "before", "confirm": true
        });
        let upid = "UPID:pve01:00001234:00005678:65F00000:qmstart:100:root@pam:";
        let task = json!({ "node": "pve01", "upid": upid });
        let args = [
            ("proxmox_delete_snapshot", snapshot.clone()),
            ("proxmox_rollback_snapshot", snapshot),
            (
                "proxmox_get_disk_smart",
                json!({ "node": "pve01", "disk": "/dev/sda" }),
            ),
            ("proxmox_get_task_log", task.clone()),
            ("proxmox_get_task_status", task),
        ];
        assert_broken_answers(&reg, &upstream, &args).await;
    }
}
