use std::sync::Arc;

use mcp_core::protocol::ToolRegistry;
use mcp_core::server::run_service;

use unifi_mcp::client;
use unifi_mcp::tools;

const SERVICE_NAME: &str = "unifi-mcp";
const DEFAULT_PORT: u16 = 8765;

#[tokio::main]
async fn main() {
    run_service(
        SERVICE_NAME,
        env!("CARGO_PKG_VERSION"),
        DEFAULT_PORT,
        || {
            let client = Arc::new(client::UniFiClient::from_env()?);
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
    use axum::routing::{get, post, put};
    use axum::{Json, Router};
    use mcp_core::audit::AuditLogger;
    use mcp_core::protocol::ToolRegistry;
    use serde_json::{json, Value};

    use crate::SERVICE_NAME;
    use unifi_mcp::client::UniFiClient;
    use unifi_mcp::tools;

    fn test_audit_path(label: &str) -> PathBuf {
        let audit_dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-audit");
        std::fs::create_dir_all(&audit_dir).unwrap();
        let path = audit_dir.join(format!("unifi-mcp-{label}-{}.jsonl", std::process::id()));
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

    async fn spawn_mock_unifi() -> String {
        let app = Router::new()
            .route(
                "/proxy/network/integration/v1/info",
                get(|| async { Json(json!({ "applicationVersion": "11.1.0" })) }),
            )
            .route(
                "/proxy/network/integration/v1/sites",
                get(|| async {
                    Json(json!({ "data": [{ "id": "site-default-001", "name": "Default" }] }))
                }),
            )
            .route(
                "/proxy/network/integration/v1/sites/site-default-001/devices",
                get(|| async {
                    Json(json!({ "data": [{ "id": "dev-001", "name": "SW-CORE", "state": "ONLINE" }] }))
                }),
            )
            .route(
                "/proxy/network/integration/v1/sites/site-default-001/devices/dev-001",
                get(|| async { Json(json!({ "id": "dev-001", "name": "SW-CORE" })) }),
            )
            .route(
                "/proxy/network/integration/v1/sites/site-default-001/clients",
                get(|| async {
                    Json(json!({ "data": [{ "id": "cli-001", "macAddress": "aa:bb:cc:dd:ee:ff" }] }))
                }),
            )
            .route(
                "/proxy/network/integration/v1/sites/site-default-001/firewall/policies",
                get(|| async {
                    Json(json!({ "data": [{ "id": "pol-1", "name": "Allow LAN" }] }))
                })
                .post(|Json(body): Json<Value>| async move {
                    Json(json!({ "id": "pol-new-1", "created": body }))
                }),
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
                .put(|| async { Json(json!({ "id": "vpn-1", "enabled": false })) })
                .delete(|| async { Json(json!({ "deleted": true })) }),
            )
            .route(
                "/proxy/network/integration/v1/sites/site-default-001/firewall/policies/user-1",
                get(|| async {
                    Json(json!({
                        "id": "user-1",
                        "name": "Allow IoT to Printer",
                        "enabled": true,
                        "metadata": { "origin": "USER_DEFINED" }
                    }))
                })
                .put(|Json(body): Json<Value>| async move { Json(body) })
                .delete(|| async { StatusCode::NO_CONTENT }),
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
                put(|Json(body): Json<Value>| async move {
                    Json(json!({ "meta": { "rc": "ok" }, "received": body }))
                }),
            )
            .route(
                "/proxy/network/api/s/default/rest/portconf",
                get(|| async {
                    Json(json!({ "data": [{ "_id": "prof-vlan10", "name": "VLAN10-Server" }] }))
                }),
            )
            .route(
                "/proxy/network/api/s/default/rest/user",
                get(|| async {
                    Json(json!({
                        "data": [
                            { "_id": "usr-001", "mac": "aa:bb:cc:dd:ee:ff", "name": "lab-host", "use_fixedip": true },
                            { "_id": "usr-002", "mac": "11:22:33:44:55:66", "name": "dhcp-host", "use_fixedip": false }
                        ]
                    }))
                }),
            )
            .route(
                "/proxy/network/api/s/default/rest/user/usr-001",
                put(|Json(body): Json<Value>| async move {
                    Json(json!({ "meta": { "rc": "ok" }, "received": body }))
                }),
            )
            .route(
                "/proxy/network/integration/v1/sites/site-default-001/firewall/policies/missing-1",
                get(|| async { (StatusCode::NOT_FOUND, Json(json!({ "error": "not found" }))) }),
            )
            .route(
                "/proxy/network/integration/v1/sites/site-default-001/error-test",
                post(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn registers_all_25_tools_with_expected_annotations() {
        let base = spawn_mock_unifi().await;
        let client = Arc::new(UniFiClient::new_for_test(base, "example-unifi-key"));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        assert_eq!(reg.len(), 25);
        let defs = reg.list();
        let ro_count = defs.iter().filter(|d| d.annotations.read_only_hint).count();
        let write_count = defs
            .iter()
            .filter(|d| !d.annotations.read_only_hint)
            .count();
        assert_eq!(ro_count, 20);
        assert_eq!(write_count, 5);

        let delete_def = reg.get("delete_firewall_policy").unwrap().definition();
        assert!(delete_def.annotations.destructive_hint);
    }

    #[tokio::test]
    async fn read_tools_execute_and_validate_pagination_and_ids() {
        let base = spawn_mock_unifi().await;
        let client = Arc::new(UniFiClient::new_for_test(base, "example-unifi-key"));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        let sites = reg
            .get("list_sites")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert!(sites.to_string().contains("site-default-001"));

        let devices = reg
            .get("list_devices")
            .unwrap()
            .call(json!({ "limit": 50, "offset": 0 }))
            .await
            .unwrap();
        assert_eq!(devices["data"][0]["name"], "SW-CORE");

        let dev = reg
            .get("get_device_details")
            .unwrap()
            .call(json!({ "device_id": "dev-001" }))
            .await
            .unwrap();
        assert_eq!(dev["id"], "dev-001");

        let configured_fixed = reg
            .get("list_known_clients")
            .unwrap()
            .call(json!({ "fixed_ip_only": true }))
            .await
            .unwrap();
        assert_eq!(configured_fixed["count"], 1);

        let configured_all = reg
            .get("list_known_clients")
            .unwrap()
            .call(json!({ "fixed_ip_only": false }))
            .await
            .unwrap();
        assert_eq!(configured_all["count"], 2);

        // Invalid pagination and path-traversal IDs rejected
        assert!(reg
            .get("list_devices")
            .unwrap()
            .call(json!({ "limit": 0 }))
            .await
            .is_err());
        assert!(reg
            .get("list_devices")
            .unwrap()
            .call(json!({ "limit": 501 }))
            .await
            .is_err());
        assert!(reg
            .get("list_devices")
            .unwrap()
            .call(json!({ "offset": -1 }))
            .await
            .is_err());
        assert!(reg
            .get("get_device_details")
            .unwrap()
            .call(json!({ "device_id": "../evil" }))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn create_firewall_policy_validates_inputs_and_logs_audit() {
        let base = spawn_mock_unifi().await;
        let audit_path = test_audit_path("create-fw");
        let audit = AuditLogger::with_file(SERVICE_NAME, audit_path.clone());
        let client = Arc::new(UniFiClient::new_for_test_with_audit(
            base,
            "example-unifi-key",
            audit,
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        let tool = reg.get("create_firewall_policy").unwrap();

        // Invalid action_type
        assert!(tool
            .call(json!({
                "name": "Bad Action",
                "action_type": "DROP_ALL",
                "source_zone_id": "zone-1",
                "destination_zone_id": "zone-2"
            }))
            .await
            .is_err());

        // Invalid ip_protocol
        assert!(tool
            .call(json!({
                "name": "Bad Proto",
                "action_type": "ALLOW",
                "source_zone_id": "zone-1",
                "destination_zone_id": "zone-2",
                "ip_protocol": "SCTP"
            }))
            .await
            .is_err());

        // Invalid source_ips CIDR
        assert!(tool
            .call(json!({
                "name": "Bad IP",
                "action_type": "ALLOW",
                "source_zone_id": "zone-1",
                "destination_zone_id": "zone-2",
                "source_ips": ["999.999.1.1/32"]
            }))
            .await
            .is_err());

        // Invalid destination_ports
        assert!(tool
            .call(json!({
                "name": "Bad Port",
                "action_type": "ALLOW",
                "source_zone_id": "zone-1",
                "destination_zone_id": "zone-2",
                "destination_ports": ["not-a-port"]
            }))
            .await
            .is_err());

        // Invalid zone ID
        assert!(tool
            .call(json!({
                "name": "Bad Zone",
                "action_type": "ALLOW",
                "source_zone_id": "../zone",
                "destination_zone_id": "zone-2"
            }))
            .await
            .is_err());

        // Valid policy creation succeeds and writes JSON audit log
        let created = tool
            .call(json!({
                "name": "Allow MCP Hub to UDM",
                "action_type": "ALLOW",
                "source_zone_id": "zone-servers",
                "destination_zone_id": "zone-gateway",
                "source_ips": ["192.0.2.10/32"],
                "destination_ports": ["443"],
                "ip_protocol": "TCP",
                "ip_version": "IPV4"
            }))
            .await
            .unwrap();
        assert_eq!(created["id"], "pol-new-1");

        let events = read_audit_events(&audit_path);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["tool"], "create_firewall_policy");
        assert_eq!(events[0]["outcome"], "ok");
        let _ = std::fs::remove_file(&audit_path);
    }

    #[tokio::test]
    async fn update_and_delete_firewall_policy_enforce_guards_and_audit() {
        let base = spawn_mock_unifi().await;
        let audit_path = test_audit_path("upd-del-fw");
        let audit = AuditLogger::with_file(SERVICE_NAME, audit_path.clone());
        let client = Arc::new(UniFiClient::new_for_test_with_audit(
            base,
            "example-unifi-key",
            audit,
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        let update = reg.get("update_firewall_policy").unwrap();
        let delete = reg.get("delete_firewall_policy").unwrap();

        // SYSTEM_DEFINED blocked for both update and delete
        assert!(update
            .call(json!({ "policy_id": "sys-1", "enabled": false }))
            .await
            .is_err());
        assert!(delete.call(json!({ "policy_id": "sys-1" })).await.is_err());

        // Protected WireGuard policy blocked without confirm_protected=true
        assert!(update
            .call(json!({ "policy_id": "vpn-1", "enabled": false }))
            .await
            .is_err());
        assert!(delete.call(json!({ "policy_id": "vpn-1" })).await.is_err());

        // Invalid policy_id rejected
        assert!(update
            .call(json!({ "policy_id": "../sys-1", "enabled": false }))
            .await
            .is_err());

        // Non-existent policy propagates HTTP error
        assert!(delete
            .call(json!({ "policy_id": "missing-1" }))
            .await
            .is_err());

        // Valid USER_DEFINED update and delete succeed and emit audit events
        let updated = update
            .call(json!({ "policy_id": "user-1", "enabled": false, "logging_enabled": true }))
            .await
            .unwrap();
        assert_eq!(updated["enabled"], false);

        let deleted = delete.call(json!({ "policy_id": "user-1" })).await.unwrap();
        assert!(deleted.is_object());

        let events = read_audit_events(&audit_path);
        assert!(events
            .iter()
            .any(|e| e["tool"] == "update_firewall_policy" && e["outcome"] == "ok"));
        assert!(events
            .iter()
            .any(|e| e["tool"] == "delete_firewall_policy" && e["outcome"] == "ok"));
        let _ = std::fs::remove_file(&audit_path);
    }

    #[tokio::test]
    async fn switch_port_profile_enforces_uplink_guard_validation_and_audit() {
        let base = spawn_mock_unifi().await;
        let audit_path = test_audit_path("port-prof");
        let audit = AuditLogger::with_file(SERVICE_NAME, audit_path.clone());
        let client = Arc::new(UniFiClient::new_for_test_with_audit(
            base,
            "example-unifi-key",
            audit,
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        let tool = reg.get("update_switch_port").unwrap();

        // Uplink port 1 blocked without confirm_uplink=true
        assert!(tool
            .call(json!({
                "device_name_or_mac": "SW-CORE",
                "port_idx": 1,
                "port_profile_id": "prof-vlan10"
            }))
            .await
            .is_err());

        // Invalid port_idx rejected
        assert!(tool
            .call(json!({
                "device_name_or_mac": "SW-CORE",
                "port_idx": 0,
                "port_profile_id": "prof-vlan10"
            }))
            .await
            .is_err());

        // Unknown device rejected
        assert!(tool
            .call(json!({
                "device_name_or_mac": "NONEXISTENT-SW",
                "port_idx": 2,
                "port_profile_id": "prof-vlan10"
            }))
            .await
            .is_err());

        // Invalid portconf_id rejected
        assert!(tool
            .call(json!({
                "device_name_or_mac": "SW-CORE",
                "port_idx": 2,
                "port_profile_id": "../bad-prof"
            }))
            .await
            .is_err());

        // Invalid VLAN ID (> 4094) rejected
        assert!(tool
            .call(json!({
                "device_name_or_mac": "SW-CORE",
                "port_idx": 2,
                "native_vlan_id": 5000
            }))
            .await
            .is_err());

        // Non-uplink port 2 succeeds and logs audit event
        let res = tool
            .call(json!({
                "device_name_or_mac": "SW-CORE",
                "port_idx": 2,
                "port_profile_id": "prof-vlan10",
                "port_name": "Proxmox-Host"
            }))
            .await
            .unwrap();
        assert!(res.to_string().contains("2"));

        let events = read_audit_events(&audit_path);
        assert!(events
            .iter()
            .any(|e| e["tool"] == "update_switch_port" && e["outcome"] == "ok"));
        let _ = std::fs::remove_file(&audit_path);
    }

    #[tokio::test]
    async fn set_client_fixed_ip_validates_mac_and_ip_and_logs_audit() {
        let base = spawn_mock_unifi().await;
        let audit_path = test_audit_path("fixed-ip");
        let audit = AuditLogger::with_file(SERVICE_NAME, audit_path.clone());
        let client = Arc::new(UniFiClient::new_for_test_with_audit(
            base,
            "example-unifi-key",
            audit,
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        let tool = reg.get("set_client_fixed_ip").unwrap();

        // Invalid MAC rejected
        assert!(tool
            .call(json!({
                "mac_address": "not-a-mac",
                "fixed_ip": "192.0.2.50"
            }))
            .await
            .is_err());

        // Invalid IPv4 rejected
        assert!(tool
            .call(json!({
                "mac_address": "aa:bb:cc:dd:ee:ff",
                "fixed_ip": "999.0.0.1"
            }))
            .await
            .is_err());

        // Unknown client MAC rejected
        assert!(tool
            .call(json!({
                "mac_address": "de:ad:be:ef:00:01",
                "fixed_ip": "192.0.2.50"
            }))
            .await
            .is_err());

        // Valid fixed IP assignment succeeds and logs audit event
        let ok = tool
            .call(json!({
                "mac_address": "aa:bb:cc:dd:ee:ff",
                "fixed_ip": "192.0.2.50",
                "use_fixedip": true
            }))
            .await
            .unwrap();
        assert!(ok.to_string().contains("192.0.2.50"));

        let events = read_audit_events(&audit_path);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["tool"], "set_client_fixed_ip");
        assert_eq!(events[0]["outcome"], "ok");
        let _ = std::fs::remove_file(&audit_path);
    }

    #[tokio::test]
    async fn all_tools_reject_unknown_field_with_zero_upstream_calls() {
        let (base, _port, hits) = mcp_core::test_support::spawn_counting_tcp_upstream().await;
        let client = Arc::new(UniFiClient::new_for_test(base, "example-unifi-key"));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        mcp_core::test_support::assert_all_tools_enforce_schema(crate::SERVICE_NAME, &reg, &hits)
            .await;
    }
}
