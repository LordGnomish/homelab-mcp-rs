mod client;
mod firewall;
mod tools;

#[cfg(test)]
mod openapi_check;

use std::sync::Arc;

use mcp_core::protocol::ToolRegistry;
use mcp_core::server::run_service;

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
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use axum::body::Bytes;
    use axum::extract::State;
    use axum::http::{Method, StatusCode, Uri};
    use axum::response::{IntoResponse, Response};
    use axum::routing::any;
    use axum::{Json, Router};
    use mcp_core::audit::AuditLogger;
    use mcp_core::protocol::ToolRegistry;
    use serde_json::{json, Value};

    use crate::client::UniFiClient;
    use crate::openapi_check::{parse_query, validate_recorded_request, RecordedRequest};
    use crate::tools;
    use crate::SERVICE_NAME;

    const SITE: &str = "site-default-001";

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

    fn sample_policy(id: &str, name: &str, origin: Option<&str>) -> Value {
        let mut policy = json!({
            "id": id,
            "index": 10000,
            "name": name,
            "enabled": true,
            "description": "fixture",
            "loggingEnabled": true,
            "action": { "type": "ALLOW", "allowReturnTraffic": true },
            "source": { "zoneId": "zone-src" },
            "destination": { "zoneId": "zone-dst" },
            "ipProtocolScope": { "ipVersion": "IPV4" }
        });
        if let Some(origin) = origin {
            policy["metadata"] = json!({ "origin": origin });
        }
        policy
    }

    #[derive(Clone)]
    struct MockHandle {
        inner: Arc<Mutex<MockState>>,
    }

    struct MockState {
        version: String,
        policies: HashMap<String, Value>,
        requests: Vec<RecordedRequest>,
        created: u32,
        mismatch_after_write: bool,
    }

    impl MockHandle {
        fn new(version: &str) -> Self {
            let mut policies = HashMap::new();
            policies.insert(
                "sys-1".to_string(),
                sample_policy("sys-1", "Block Invalid", Some("SYSTEM_DEFINED")),
            );
            policies.insert(
                "vpn-1".to_string(),
                sample_policy("vpn-1", "Allow WireGuard Management", Some("USER_DEFINED")),
            );
            policies.insert(
                "user-1".to_string(),
                sample_policy("user-1", "Allow IoT to Printer", Some("USER_DEFINED")),
            );
            policies.insert(
                "derived-1".to_string(),
                sample_policy("derived-1", "Derived return", Some("DERIVED")),
            );
            policies.insert(
                "no-origin-1".to_string(),
                sample_policy("no-origin-1", "Missing origin", None),
            );
            Self {
                inner: Arc::new(Mutex::new(MockState {
                    version: version.to_string(),
                    policies,
                    requests: Vec::new(),
                    created: 0,
                    mismatch_after_write: false,
                })),
            }
        }

        fn requests(&self) -> Vec<RecordedRequest> {
            self.inner.lock().unwrap().requests.clone()
        }

        fn last_write_body(&self) -> Value {
            self.inner
                .lock()
                .unwrap()
                .requests
                .iter()
                .rev()
                .find(|r| r.method == "POST" || r.method == "PUT")
                .and_then(|r| r.body.clone())
                .expect("write body")
        }

        fn set_mismatch(&self) {
            self.inner.lock().unwrap().mismatch_after_write = true;
        }
    }

    async fn spawn_mock_unifi() -> String {
        spawn_mock_with_handle(MockHandle::new("11.1.0")).await.0
    }

    async fn spawn_mock_with_handle(handle: MockHandle) -> (String, MockHandle) {
        let app = Router::new()
            .fallback(any(mock_handler))
            .with_state(handle.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}"), handle)
    }

    async fn mock_handler(
        State(handle): State<MockHandle>,
        method: Method,
        uri: Uri,
        body: Bytes,
    ) -> Response {
        let path = uri.path().to_string();
        let query = parse_query(uri.query());
        let parsed_body = if body.is_empty() {
            None
        } else {
            serde_json::from_slice::<Value>(&body).ok()
        };
        {
            let mut state = handle.inner.lock().unwrap();
            state.requests.push(RecordedRequest {
                method: method.as_str().to_string(),
                path: path.clone(),
                query: query.clone(),
                body: parsed_body.clone(),
            });
        }

        if path.starts_with("/proxy/network/integration") {
            if let Err(err) = validate_recorded_request(&RecordedRequest {
                method: method.as_str().to_string(),
                path: path.clone(),
                query: query.clone(),
                body: parsed_body.clone(),
            }) {
                return (StatusCode::BAD_REQUEST, Json(json!({ "error": err }))).into_response();
            }
        }

        route_mock(&handle, method, &path, parsed_body)
    }

    fn route_mock(
        handle: &MockHandle,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Response {
        let mut state = handle.inner.lock().unwrap();
        match (method.as_str(), path) {
            ("GET", "/proxy/network/integration/v1/info") => {
                Json(json!({ "applicationVersion": state.version })).into_response()
            }
            ("GET", "/proxy/network/integration/v1/sites") => Json(json!({
                "data": [{ "id": SITE, "name": "Default" }]
            }))
            .into_response(),
            ("GET", "/proxy/network/integration/v1/sites/site-default-001/devices") => Json(json!({
                "data": [{ "id": "dev-001", "name": "example-switch", "state": "ONLINE" }]
            }))
            .into_response(),
            ("GET", "/proxy/network/integration/v1/sites/site-default-001/devices/dev-001") => {
                Json(json!({ "id": "dev-001", "name": "example-switch" })).into_response()
            }
            ("GET", "/proxy/network/integration/v1/sites/site-default-001/clients") => Json(json!({
                "data": [{ "id": "cli-001", "macAddress": "aa:bb:cc:dd:ee:ff" }]
            }))
            .into_response(),
            ("GET", "/proxy/network/integration/v1/sites/site-default-001/firewall/policies") => {
                let data: Vec<Value> = state.policies.values().cloned().collect();
                Json(json!({ "data": data })).into_response()
            }
            ("POST", "/proxy/network/integration/v1/sites/site-default-001/firewall/policies") => {
                let Some(mut stored) = body else {
                    return StatusCode::BAD_REQUEST.into_response();
                };
                state.created += 1;
                let id = format!("pol-created-{}", state.created);
                stored["id"] = json!(id);
                stored["index"] = json!(10000 + state.created);
                stored["metadata"] = json!({ "origin": "USER_DEFINED" });
                if state.mismatch_after_write {
                    stored["name"] = json!("stored-different-name");
                }
                state.policies.insert(id.clone(), stored.clone());
                (StatusCode::CREATED, Json(stored)).into_response()
            }
            _ if path.starts_with(
                "/proxy/network/integration/v1/sites/site-default-001/firewall/policies/",
            ) =>
            {
                let id = path.rsplit('/').next().unwrap_or("").to_string();
                match method.as_str() {
                    "GET" => match state.policies.get(&id) {
                        Some(policy) => Json(policy.clone()).into_response(),
                        None => (
                            StatusCode::NOT_FOUND,
                            Json(json!({ "error": "not found" })),
                        )
                            .into_response(),
                    },
                    "PUT" => {
                        if !state.policies.contains_key(&id) {
                            return (
                                StatusCode::NOT_FOUND,
                                Json(json!({ "error": "not found" })),
                            )
                                .into_response();
                        }
                        let Some(mut stored) = body else {
                            return StatusCode::BAD_REQUEST.into_response();
                        };
                        stored["id"] = json!(id);
                        stored["index"] = json!(10000);
                        stored["metadata"] = json!({ "origin": "USER_DEFINED" });
                        if state.mismatch_after_write {
                            stored["enabled"] = json!(true);
                            stored["name"] = json!("stored-different-name");
                        }
                        state.policies.insert(id, stored.clone());
                        Json(stored).into_response()
                    }
                    "DELETE" => {
                        if state.policies.remove(&id).is_some() {
                            StatusCode::NO_CONTENT.into_response()
                        } else {
                            (
                                StatusCode::NOT_FOUND,
                                Json(json!({ "error": "not found" })),
                            )
                                .into_response()
                        }
                    }
                    _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
                }
            }
            ("GET", "/proxy/network/api/s/default/stat/device") => Json(json!({
                "data": [{
                    "_id": "dev-001",
                    "name": "example-switch",
                    "mac": "00:11:22:33:44:55",
                    "port_table": [
                        { "port_idx": 1, "is_uplink": true },
                        { "port_idx": 2, "is_uplink": false }
                    ],
                    "port_overrides": []
                }]
            }))
            .into_response(),
            ("PUT", "/proxy/network/api/s/default/rest/device/dev-001") => {
                Json(json!({ "meta": { "rc": "ok" }, "received": body })).into_response()
            }
            ("GET", "/proxy/network/api/s/default/rest/portconf") => Json(json!({
                "data": [{ "_id": "prof-vlan10", "name": "VLAN10-Server" }]
            }))
            .into_response(),
            ("GET", "/proxy/network/api/s/default/rest/user") => Json(json!({
                "data": [
                    { "_id": "usr-001", "mac": "aa:bb:cc:dd:ee:ff", "name": "lab-host", "use_fixedip": true },
                    { "_id": "usr-002", "mac": "11:22:33:44:55:66", "name": "dhcp-host", "use_fixedip": false }
                ]
            }))
            .into_response(),
            ("PUT", "/proxy/network/api/s/default/rest/user/usr-001") => {
                Json(json!({ "meta": { "rc": "ok" }, "received": body })).into_response()
            }
            ("POST", "/proxy/network/integration/v1/sites/site-default-001/error-test") => {
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
            _ => (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": format!("no mock for {path}") })),
            )
                .into_response(),
        }
    }

    fn registry_for(base: String) -> ToolRegistry {
        let client = Arc::new(UniFiClient::new_for_test(base, "example-unifi-key"));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        reg
    }

    fn base_create() -> Value {
        json!({
            "name": "Allow lab to gateway",
            "action_type": "ALLOW",
            "source_zone_id": "zone-src",
            "destination_zone_id": "zone-dst"
        })
    }

    #[tokio::test]
    async fn registers_all_25_tools_with_expected_annotations() {
        let base = spawn_mock_unifi().await;
        let reg = registry_for(base);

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
        let reg = registry_for(base);

        let sites = reg
            .get("list_sites")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert!(sites.to_string().contains(SITE));

        let devices = reg
            .get("list_devices")
            .unwrap()
            .call(json!({ "limit": 50, "offset": 0 }))
            .await
            .unwrap();
        assert_eq!(devices["data"][0]["name"], "example-switch");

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
        let (base, handle) = spawn_mock_with_handle(MockHandle::new("11.1.0")).await;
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

        assert!(tool
            .call(json!({
                "name": "Bad Action",
                "action_type": "DROP_ALL",
                "source_zone_id": "zone-1",
                "destination_zone_id": "zone-2"
            }))
            .await
            .is_err());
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
        assert!(tool
            .call(json!({
                "name": "Bad Zone",
                "action_type": "ALLOW",
                "source_zone_id": "../zone",
                "destination_zone_id": "zone-2"
            }))
            .await
            .is_err());

        let created = tool
            .call(json!({
                "name": "Allow MCP Hub to gateway",
                "action_type": "ALLOW",
                "source_zone_id": "zone-src",
                "destination_zone_id": "zone-dst",
                "source_ips": ["192.0.2.10/32"],
                "destination_ports": ["443"],
                "ip_protocol": "TCP",
                "ip_version": "IPV4"
            }))
            .await
            .unwrap();
        assert_eq!(created["name"], "Allow MCP Hub to gateway");
        let body = handle.last_write_body();
        assert_eq!(
            body["source"]["trafficFilter"]["ipAddressFilter"]["items"][0]["type"],
            "SUBNET"
        );
        assert_eq!(
            body["destination"]["trafficFilter"]["portFilter"]["items"][0]["value"],
            443
        );
        assert!(body["destination"].get("portFilter").is_none());

        let events = read_audit_events(&audit_path);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["tool"], "create_firewall_policy");
        assert_eq!(events[0]["outcome"], "ok");
        let _ = std::fs::remove_file(&audit_path);
    }

    #[tokio::test]
    async fn update_and_delete_firewall_policy_enforce_guards_and_audit() {
        let (base, handle) = spawn_mock_with_handle(MockHandle::new("11.1.0")).await;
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

        assert!(update
            .call(json!({ "policy_id": "sys-1", "enabled": false }))
            .await
            .is_err());
        assert!(delete.call(json!({ "policy_id": "sys-1" })).await.is_err());
        assert!(update
            .call(json!({ "policy_id": "derived-1", "enabled": false }))
            .await
            .is_err());
        assert!(delete
            .call(json!({ "policy_id": "no-origin-1" }))
            .await
            .is_err());

        assert!(update
            .call(json!({ "policy_id": "vpn-1", "enabled": false }))
            .await
            .is_err());
        assert!(delete.call(json!({ "policy_id": "vpn-1" })).await.is_err());

        assert!(update
            .call(json!({ "policy_id": "../sys-1", "enabled": false }))
            .await
            .is_err());
        assert!(delete
            .call(json!({ "policy_id": "missing-1" }))
            .await
            .is_err());

        let updated = update
            .call(json!({ "policy_id": "user-1", "enabled": false, "logging_enabled": true }))
            .await
            .unwrap();
        assert_eq!(updated["enabled"], false);
        let put = handle.last_write_body();
        assert!(put.get("id").is_none());
        assert!(put.get("index").is_none());
        assert!(put.get("metadata").is_none());
        assert_eq!(put["enabled"], false);
        assert_eq!(put["loggingEnabled"], true);

        let deleted = delete.call(json!({ "policy_id": "user-1" })).await.unwrap();
        assert_eq!(deleted["deleted"], true);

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

        assert!(tool
            .call(json!({
                "device_name_or_mac": "example-switch",
                "port_idx": 1,
                "port_profile_id": "prof-vlan10"
            }))
            .await
            .is_err());
        assert!(tool
            .call(json!({
                "device_name_or_mac": "example-switch",
                "port_idx": 0,
                "port_profile_id": "prof-vlan10"
            }))
            .await
            .is_err());
        assert!(tool
            .call(json!({
                "device_name_or_mac": "NONEXISTENT-SW",
                "port_idx": 2,
                "port_profile_id": "prof-vlan10"
            }))
            .await
            .is_err());
        assert!(tool
            .call(json!({
                "device_name_or_mac": "example-switch",
                "port_idx": 2,
                "port_profile_id": "../bad-prof"
            }))
            .await
            .is_err());
        assert!(tool
            .call(json!({
                "device_name_or_mac": "example-switch",
                "port_idx": 2,
                "native_vlan_id": 5000
            }))
            .await
            .is_err());

        let res = tool
            .call(json!({
                "device_name_or_mac": "example-switch",
                "port_idx": 2,
                "port_profile_id": "prof-vlan10",
                "port_name": "lab-uplink-spare"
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

        assert!(tool
            .call(json!({
                "mac_address": "not-a-mac",
                "fixed_ip": "192.0.2.50"
            }))
            .await
            .is_err());
        assert!(tool
            .call(json!({
                "mac_address": "aa:bb:cc:dd:ee:ff",
                "fixed_ip": "999.0.0.1"
            }))
            .await
            .is_err());
        assert!(tool
            .call(json!({
                "mac_address": "de:ad:be:ef:00:01",
                "fixed_ip": "192.0.2.50"
            }))
            .await
            .is_err());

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

    #[test]
    fn stored_openapi_file_has_published_version() {
        let raw = include_str!("../openapi/unifi-network-10.2.105.openapi.json");
        let spec: Value = serde_json::from_str(raw).unwrap();
        assert_eq!(spec["info"]["version"], "10.2.105");
        let version_file = include_str!("../openapi/VERSION");
        assert!(version_file.contains("10.2.105"));
    }

    #[test]
    fn fake_upstream_rejects_body_that_breaks_openapi() {
        let err = validate_recorded_request(&RecordedRequest {
            method: "POST".to_string(),
            path: "/proxy/network/integration/v1/sites/site-default-001/firewall/policies"
                .to_string(),
            query: vec![],
            body: Some(json!({
                "name": "bad",
                "enabled": true,
                "loggingEnabled": true,
                "action": { "type": "ALLOW", "allowReturnTraffic": true },
                "source": { "zoneId": "zone-src" },
                "destination": {
                    "zoneId": "zone-dst",
                    "portFilter": { "items": ["443"] }
                },
                "ipProtocolScope": { "ipVersion": "IPV4", "protocolFilter": { "type": "TCP" } }
            })),
        })
        .unwrap_err();
        assert!(
            err.contains("unknown field")
                || err.contains("discriminator")
                || err.contains("protocolFilter")
                || err.contains("portFilter"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn create_refuses_network_older_than_10_2() {
        let (base, handle) = spawn_mock_with_handle(MockHandle::new("10.1.85")).await;
        let reg = registry_for(base);
        let err = reg
            .get("create_firewall_policy")
            .unwrap()
            .call(base_create())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("10.2"));
        assert!(handle.requests().iter().all(|r| r.method != "POST"));
    }

    #[tokio::test]
    async fn create_readback_mismatch_is_an_error() {
        let handle = MockHandle::new("10.2.105");
        handle.set_mismatch();
        let (base, _) = spawn_mock_with_handle(handle).await;
        let reg = registry_for(base);
        let err = reg
            .get("create_firewall_policy")
            .unwrap()
            .call(base_create())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("differs from the request"));
    }

    #[tokio::test]
    async fn update_readback_mismatch_is_an_error() {
        let handle = MockHandle::new("10.2.105");
        handle.set_mismatch();
        let (base, _) = spawn_mock_with_handle(handle).await;
        let reg = registry_for(base);
        let err = reg
            .get("update_firewall_policy")
            .unwrap()
            .call(json!({ "policy_id": "user-1", "enabled": false }))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("differs from the request"));
    }

    #[tokio::test]
    async fn block_ipv4_rule_says_so_in_the_answer() {
        let (base, _) = spawn_mock_with_handle(MockHandle::new("11.1.0")).await;
        let reg = registry_for(base);
        let mut args = base_create();
        args["action_type"] = json!("BLOCK");
        args["ip_version"] = json!("IPV4");
        let created = reg
            .get("create_firewall_policy")
            .unwrap()
            .call(args)
            .await
            .unwrap();
        assert_eq!(created["coverageNote"], "This BLOCK rule covers IPv4 only.");
    }

    #[tokio::test]
    async fn create_refuses_when_ip_and_network_restrictions_cannot_both_be_sent() {
        let (base, handle) = spawn_mock_with_handle(MockHandle::new("11.1.0")).await;
        let reg = registry_for(base);
        let mut args = base_create();
        args["source_ips"] = json!(["192.0.2.10"]);
        args["source_network_ids"] = json!(["net-1"]);
        assert!(reg
            .get("create_firewall_policy")
            .unwrap()
            .call(args)
            .await
            .is_err());
        assert!(handle.requests().iter().all(|r| r.method != "POST"));
    }

    async fn create_and_body(args: Value) -> (Value, Value, MockHandle) {
        let (base, handle) = spawn_mock_with_handle(MockHandle::new("11.1.0")).await;
        let reg = registry_for(base);
        let created = reg
            .get("create_firewall_policy")
            .unwrap()
            .call(args)
            .await
            .unwrap();
        let body = handle.last_write_body();
        (created, body, handle)
    }

    #[tokio::test]
    async fn create_field_name_is_in_the_body() {
        let mut args = base_create();
        args["name"] = json!("Field name proof");
        let (_, body, _) = create_and_body(args).await;
        assert_eq!(body["name"], "Field name proof");
    }

    #[tokio::test]
    async fn create_field_action_type_is_in_the_body() {
        let mut args = base_create();
        args["action_type"] = json!("REJECT");
        let (_, body, _) = create_and_body(args).await;
        assert_eq!(body["action"]["type"], "REJECT");
        assert!(body["action"].get("allowReturnTraffic").is_none());
    }

    #[tokio::test]
    async fn create_field_source_zone_id_is_in_the_body() {
        let mut args = base_create();
        args["source_zone_id"] = json!("zone-src-proof");
        let (_, body, _) = create_and_body(args).await;
        assert_eq!(body["source"]["zoneId"], "zone-src-proof");
    }

    #[tokio::test]
    async fn create_field_destination_zone_id_is_in_the_body() {
        let mut args = base_create();
        args["destination_zone_id"] = json!("zone-dst-proof");
        let (_, body, _) = create_and_body(args).await;
        assert_eq!(body["destination"]["zoneId"], "zone-dst-proof");
    }

    #[tokio::test]
    async fn create_field_source_ips_is_in_the_body() {
        let mut args = base_create();
        args["source_ips"] = json!(["192.0.2.10"]);
        let (_, body, _) = create_and_body(args).await;
        assert_eq!(body["source"]["trafficFilter"]["type"], "IP_ADDRESS");
        assert_eq!(
            body["source"]["trafficFilter"]["ipAddressFilter"]["matchOpposite"],
            false
        );
        assert_eq!(
            body["source"]["trafficFilter"]["ipAddressFilter"]["items"][0]["value"],
            "192.0.2.10"
        );
        assert_eq!(
            body["source"]["trafficFilter"]["ipAddressFilter"]["items"][0]["type"],
            "IP_ADDRESS"
        );
    }

    #[tokio::test]
    async fn create_field_destination_ips_is_in_the_body() {
        let mut args = base_create();
        args["destination_ips"] = json!(["192.0.2.20/32"]);
        let (_, body, _) = create_and_body(args).await;
        assert_eq!(
            body["destination"]["trafficFilter"]["ipAddressFilter"]["items"][0]["value"],
            "192.0.2.20/32"
        );
    }

    #[tokio::test]
    async fn create_field_source_network_ids_is_in_the_body() {
        let mut args = base_create();
        args["source_network_ids"] = json!(["net-src-1"]);
        let (_, body, _) = create_and_body(args).await;
        assert_eq!(body["source"]["trafficFilter"]["type"], "NETWORK");
        assert_eq!(
            body["source"]["trafficFilter"]["networkFilter"]["networkIds"][0],
            "net-src-1"
        );
        assert_eq!(
            body["source"]["trafficFilter"]["networkFilter"]["matchOpposite"],
            false
        );
    }

    #[tokio::test]
    async fn create_field_destination_network_ids_is_in_the_body() {
        let mut args = base_create();
        args["destination_network_ids"] = json!(["net-dst-1"]);
        let (_, body, _) = create_and_body(args).await;
        assert_eq!(
            body["destination"]["trafficFilter"]["networkFilter"]["networkIds"][0],
            "net-dst-1"
        );
    }

    #[tokio::test]
    async fn create_field_source_ports_is_in_the_body() {
        let mut args = base_create();
        args["source_ports"] = json!(["443"]);
        let (_, body, _) = create_and_body(args).await;
        assert_eq!(body["source"]["trafficFilter"]["type"], "PORT");
        assert_eq!(
            body["source"]["trafficFilter"]["portFilter"]["type"],
            "PORTS"
        );
        assert_eq!(
            body["source"]["trafficFilter"]["portFilter"]["matchOpposite"],
            false
        );
        assert_eq!(
            body["source"]["trafficFilter"]["portFilter"]["items"][0]["value"],
            443
        );
    }

    #[tokio::test]
    async fn create_field_destination_ports_is_in_the_body() {
        let mut args = base_create();
        args["destination_ports"] = json!(["80-81"]);
        let (_, body, _) = create_and_body(args).await;
        assert_eq!(
            body["destination"]["trafficFilter"]["portFilter"]["items"][0]["start"],
            80
        );
        assert_eq!(
            body["destination"]["trafficFilter"]["portFilter"]["items"][0]["stop"],
            81
        );
    }

    #[tokio::test]
    async fn create_field_ip_protocol_is_in_the_body() {
        let mut args = base_create();
        args["ip_protocol"] = json!("UDP");
        let (_, body, _) = create_and_body(args).await;
        assert_eq!(
            body["ipProtocolScope"]["protocolFilter"]["type"],
            "NAMED_PROTOCOL"
        );
        assert_eq!(
            body["ipProtocolScope"]["protocolFilter"]["protocol"]["name"],
            "udp"
        );
        assert_eq!(
            body["ipProtocolScope"]["protocolFilter"]["matchOpposite"],
            false
        );
    }

    #[tokio::test]
    async fn create_field_ip_version_is_in_the_body() {
        let mut args = base_create();
        args["ip_version"] = json!("IPV4_AND_IPV6");
        let (_, body, _) = create_and_body(args).await;
        assert_eq!(body["ipProtocolScope"]["ipVersion"], "IPV4_AND_IPV6");
    }

    #[tokio::test]
    async fn create_field_allow_return_traffic_is_in_the_body() {
        let mut args = base_create();
        args["allow_return_traffic"] = json!(false);
        let (_, body, _) = create_and_body(args).await;
        assert_eq!(body["action"]["allowReturnTraffic"], false);
    }

    #[tokio::test]
    async fn create_field_enabled_is_in_the_body() {
        let mut args = base_create();
        args["enabled"] = json!(false);
        let (_, body, _) = create_and_body(args).await;
        assert_eq!(body["enabled"], false);
    }

    #[tokio::test]
    async fn create_field_logging_enabled_is_in_the_body() {
        let mut args = base_create();
        args["logging_enabled"] = json!(false);
        let (_, body, _) = create_and_body(args).await;
        assert_eq!(body["loggingEnabled"], false);
    }

    #[tokio::test]
    async fn create_field_description_is_in_the_body() {
        let mut args = base_create();
        args["description"] = json!("field proof");
        let (_, body, _) = create_and_body(args).await;
        assert_eq!(body["description"], "field proof");
    }

    #[tokio::test]
    async fn create_field_site_id_is_in_the_path() {
        let (base, handle) = spawn_mock_with_handle(MockHandle::new("11.1.0")).await;
        let reg = registry_for(base);
        let mut args = base_create();
        args["site_id"] = json!(SITE);
        reg.get("create_firewall_policy")
            .unwrap()
            .call(args)
            .await
            .unwrap();
        assert!(handle.requests().iter().any(|r| {
            r.method == "POST"
                && r.path
                    == "/proxy/network/integration/v1/sites/site-default-001/firewall/policies"
        }));
    }

    #[tokio::test]
    async fn create_field_reason_is_not_sent_in_the_body() {
        let mut args = base_create();
        args["reason"] = json!("lab change");
        let (_, body, _) = create_and_body(args).await;
        assert!(body.get("reason").is_none());
    }

    async fn update_and_body(args: Value) -> (Value, Value) {
        let (base, handle) = spawn_mock_with_handle(MockHandle::new("11.1.0")).await;
        let reg = registry_for(base);
        let updated = reg
            .get("update_firewall_policy")
            .unwrap()
            .call(args)
            .await
            .unwrap();
        (updated, handle.last_write_body())
    }

    #[tokio::test]
    async fn update_field_policy_id_is_in_the_path() {
        let (base, handle) = spawn_mock_with_handle(MockHandle::new("11.1.0")).await;
        let reg = registry_for(base);
        reg.get("update_firewall_policy")
            .unwrap()
            .call(json!({ "policy_id": "user-1", "enabled": false }))
            .await
            .unwrap();
        assert!(handle.requests().iter().any(|r| {
            r.method == "PUT"
                && r.path
                    == "/proxy/network/integration/v1/sites/site-default-001/firewall/policies/user-1"
        }));
    }

    #[tokio::test]
    async fn update_field_enabled_is_in_the_body() {
        let (_, body) = update_and_body(json!({ "policy_id": "user-1", "enabled": false })).await;
        assert_eq!(body["enabled"], false);
    }

    #[tokio::test]
    async fn update_field_name_is_in_the_body() {
        let (_, body) =
            update_and_body(json!({ "policy_id": "user-1", "name": "Renamed policy" })).await;
        assert_eq!(body["name"], "Renamed policy");
    }

    #[tokio::test]
    async fn update_field_description_is_in_the_body() {
        let (_, body) =
            update_and_body(json!({ "policy_id": "user-1", "description": "updated" })).await;
        assert_eq!(body["description"], "updated");
    }

    #[tokio::test]
    async fn update_field_logging_enabled_is_in_the_body() {
        let (_, body) =
            update_and_body(json!({ "policy_id": "user-1", "logging_enabled": false })).await;
        assert_eq!(body["loggingEnabled"], false);
    }

    #[tokio::test]
    async fn update_field_action_type_is_in_the_body() {
        let (_, body) =
            update_and_body(json!({ "policy_id": "user-1", "action_type": "BLOCK" })).await;
        assert_eq!(body["action"]["type"], "BLOCK");
        assert!(body["action"].get("allowReturnTraffic").is_none());
    }

    #[tokio::test]
    async fn update_field_allow_return_traffic_is_in_the_body() {
        let (_, body) =
            update_and_body(json!({ "policy_id": "user-1", "allow_return_traffic": false })).await;
        assert_eq!(body["action"]["allowReturnTraffic"], false);
    }

    #[tokio::test]
    async fn update_field_site_id_is_in_the_path() {
        let (base, handle) = spawn_mock_with_handle(MockHandle::new("11.1.0")).await;
        let reg = registry_for(base);
        reg.get("update_firewall_policy")
            .unwrap()
            .call(json!({ "policy_id": "user-1", "site_id": SITE, "name": "Site proof" }))
            .await
            .unwrap();
        assert!(handle.requests().iter().any(|r| {
            r.method == "PUT"
                && r.path
                    .contains("/sites/site-default-001/firewall/policies/user-1")
        }));
    }

    #[tokio::test]
    async fn update_field_confirm_protected_allows_protected_policy() {
        let (base, handle) = spawn_mock_with_handle(MockHandle::new("11.1.0")).await;
        let reg = registry_for(base);
        reg.get("update_firewall_policy")
            .unwrap()
            .call(json!({
                "policy_id": "vpn-1",
                "enabled": false,
                "confirm_protected": true
            }))
            .await
            .unwrap();
        assert_eq!(handle.last_write_body()["enabled"], false);
    }

    #[tokio::test]
    async fn update_field_reason_is_not_sent_in_the_body() {
        let (_, body) =
            update_and_body(json!({ "policy_id": "user-1", "reason": "lab change" })).await;
        assert!(body.get("reason").is_none());
    }

    #[tokio::test]
    async fn delete_field_policy_id_is_in_the_path() {
        let (base, handle) = spawn_mock_with_handle(MockHandle::new("11.1.0")).await;
        let reg = registry_for(base);
        reg.get("delete_firewall_policy")
            .unwrap()
            .call(json!({ "policy_id": "user-1" }))
            .await
            .unwrap();
        assert!(handle.requests().iter().any(|r| {
            r.method == "DELETE"
                && r.path
                    == "/proxy/network/integration/v1/sites/site-default-001/firewall/policies/user-1"
        }));
    }

    #[tokio::test]
    async fn delete_field_site_id_is_in_the_path() {
        let (base, handle) = spawn_mock_with_handle(MockHandle::new("11.1.0")).await;
        let reg = registry_for(base);
        reg.get("delete_firewall_policy")
            .unwrap()
            .call(json!({ "policy_id": "user-1", "site_id": SITE }))
            .await
            .unwrap();
        assert!(handle.requests().iter().any(|r| r.method == "DELETE"
            && r.path
                .contains("/sites/site-default-001/firewall/policies/user-1")));
    }

    #[tokio::test]
    async fn delete_field_confirm_protected_allows_protected_policy() {
        let (base, handle) = spawn_mock_with_handle(MockHandle::new("11.1.0")).await;
        let reg = registry_for(base);
        reg.get("delete_firewall_policy")
            .unwrap()
            .call(json!({ "policy_id": "vpn-1", "confirm_protected": true }))
            .await
            .unwrap();
        assert!(handle
            .requests()
            .iter()
            .any(|r| r.method == "DELETE" && r.path.ends_with("/vpn-1")));
    }

    #[tokio::test]
    async fn delete_field_reason_is_accepted() {
        let (base, handle) = spawn_mock_with_handle(MockHandle::new("11.1.0")).await;
        let reg = registry_for(base);
        reg.get("delete_firewall_policy")
            .unwrap()
            .call(json!({ "policy_id": "user-1", "reason": "lab change" }))
            .await
            .unwrap();
        assert!(handle.requests().iter().any(|r| r.method == "DELETE"));
    }

    #[tokio::test]
    async fn every_firewall_write_request_matches_stored_openapi() {
        let (base, handle) = spawn_mock_with_handle(MockHandle::new("11.1.0")).await;
        let reg = registry_for(base);
        let mut args = base_create();
        args["source_network_ids"] = json!(["net-1"]);
        args["source_ports"] = json!(["443"]);
        args["destination_ips"] = json!(["192.0.2.8"]);
        args["destination_ports"] = json!(["80"]);
        args["ip_protocol"] = json!("TCP_UDP");
        reg.get("create_firewall_policy")
            .unwrap()
            .call(args)
            .await
            .unwrap();
        for req in handle.requests() {
            if req.path.starts_with("/proxy/network/integration") {
                validate_recorded_request(&req).unwrap();
            }
        }
    }
}
