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
    tools::finish_writes().await;
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, VecDeque};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use axum::body::Bytes;
    use axum::extract::State;
    use axum::http::{Method, StatusCode, Uri};
    use axum::response::{IntoResponse, Response};
    use axum::routing::any;
    use axum::{Json, Router};
    use mcp_core::audit::AuditLogger;
    use mcp_core::protocol::ToolRegistry;
    use mcp_core::test_support::{
        assert_answers, assert_broken_answers, assert_every_part_is_checked, assert_health,
        audit_path, checked, serve, BrokenUpstream, MarkedUpstream, R5_SECRET_MARKER as MARKER,
    };
    use serde_json::{json, Value};

    use crate::SERVICE_NAME;
    use mcp_core::openapi_check::{example_answer, parse_query};
    use unifi_mcp::client::UniFiClient;
    use unifi_mcp::tools;

    const SITE: &str = "site-default-001";
    const ZONE_A: &str = "aaaaaaaa-0000-4000-8000-000000000001";
    const ZONE_B: &str = "bbbbbbbb-0000-4000-8000-000000000002";
    const NET: &str = "cccccccc-0000-4000-8000-000000000003";

    fn test_audit_path(label: &str) -> PathBuf {
        audit_path(env!("CARGO_MANIFEST_DIR"), SERVICE_NAME, label)
    }

    /// Without the `intent` lines, one table looks at them for all servers.
    fn read_audit_events(path: &PathBuf) -> Vec<Value> {
        let content = std::fs::read_to_string(path).unwrap_or_default();
        content
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .filter(|event: &Value| event["phase"] != "intent")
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
            "source": { "zoneId": ZONE_A },
            "destination": { "zoneId": ZONE_B },
            "ipProtocolScope": { "ipVersion": "IPV4" }
        });
        if let Some(origin) = origin {
            policy["metadata"] = json!({ "origin": origin });
        }
        policy
    }

    #[derive(Debug, Clone)]
    struct RecordedRequest {
        method: String,
        path: String,
        query: Vec<(String, String)>,
        body: Option<Value>,
    }

    /// The published format for the version that the fake gateway plays. An update sends back what the
    /// gateway knows, so a request to one version does not have to fit the other.
    fn published(version: &str) -> String {
        let version = match version.starts_with("10.") {
            true => "10.2.105",
            false => "11.1.65",
        };
        let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/openapi");
        format!("{folder}/network-{version}.json")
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
        devices: Vec<Value>,
        networks: Vec<Value>,
        /// What somebody else does to the networks at the moment of a write.
        on_write: fn(&mut Vec<Value>),
        /// What the gateway does to a policy, or to the settings of all ports, when it stores them.
        on_store: fn(&mut Value),
        /// One entry per request of this method for policies, devices or networks, `None` is a normal
        /// answer.
        faults: HashMap<&'static str, VecDeque<Option<Fault>>>,
    }

    #[derive(Clone, Copy)]
    enum Fault {
        /// Nothing is done, the answer is this status.
        NotDone(u16),
        /// It is done, but the answer is this status.
        DoneBut(u16),
        /// It is done, the answer takes this many milliseconds.
        Slow(u64),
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
                    devices: serde_json::from_str(DEVICES).unwrap(),
                    networks: serde_json::from_str(NETWORKS).unwrap(),
                    on_write: |_| {},
                    on_store: |_| {},
                    faults: HashMap::new(),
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

        fn on_store(self, change: fn(&mut Value)) -> Self {
            self.inner.lock().unwrap().on_store = change;
            self
        }

        fn faults(self, method: &'static str, faults: &[Option<Fault>]) -> Self {
            let faults = faults.iter().copied().collect();
            self.inner.lock().unwrap().faults.insert(method, faults);
            self
        }

        fn policy(&self, id: &str) -> Value {
            self.inner.lock().unwrap().policies[id].clone()
        }

        fn put_policy(&self, id: &str, change: impl FnOnce(&mut Value)) {
            change(self.inner.lock().unwrap().policies.get_mut(id).unwrap());
        }

        /// Methods and bodies of all writes, in order.
        fn writes(&self) -> Vec<(String, Option<Value>)> {
            let writes = self.requests().into_iter().filter(|r| r.method != "GET");
            writes.map(|r| (r.method, r.body)).collect()
        }

        fn edit_devices(self, change: impl FnOnce(&mut Vec<Value>)) -> Self {
            change(&mut self.inner.lock().unwrap().devices);
            self
        }

        fn on_write(self, change: fn(&mut Vec<Value>)) -> Self {
            self.inner.lock().unwrap().on_write = change;
            self
        }

        fn edit_networks(self, change: impl FnOnce(&mut Vec<Value>)) -> Self {
            change(&mut self.inner.lock().unwrap().networks);
            self
        }
    }

    /// Devices and networks in the form of real answers of UniFi Network 11.1, recorded in December
    /// 2026: the fields that matter here, every value is made up. In an aggregate only the lead says
    /// that it is the uplink. A VPN and an internet line have `vlan_enabled` too.
    /// `vlan-only`, `site-vpn`, a VLAN as a text and one that is switched off were not in them, they
    /// come from the source code of go-unifi, see below. `downlink_table`, empty when nothing hangs
    /// there, and `uplink` are as in the answers that unpoller v5.31.0 has for its tests.
    const DEVICES: &str = r#"[
        {"_id": "dev-001", "name": "example-switch", "mac": "00:11:22:33:44:55", "type": "usw",
            "downlink_table": [],
            "port_table": [
                {"port_idx": 1, "is_uplink": true, "aggregated_by": false},
                {"port_idx": 2, "is_uplink": false, "aggregated_by": false},
                {"port_idx": 3, "is_uplink": false, "aggregated_by": false},
                {"port_idx": 4, "is_uplink": false, "aggregated_by": false},
                {"port_idx": 5, "is_uplink": false, "aggregated_by": 1}],
            "port_overrides": [
                {"port_idx": 1, "name": "Uplink", "op_mode": "aggregate", "aggregate_members": [1, 5], "lag_idx": 1,
                    "forward": "all", "tagged_vlan_mgmt": "auto", "native_networkconf_id": "net-lan", "setting_preference": "manual"},
                {"port_idx": 3, "name": "Camera", "poe_mode": "auto", "forward": "native", "tagged_vlan_mgmt": "block_all",
                    "native_networkconf_id": "net-vlan20", "port_security_mac_address": [], "setting_preference": "auto"},
                {"port_idx": 4, "name": "Desk", "poe_mode": "auto", "portconf_id": "prof-vlan10", "setting_preference": "auto"}]},
        {"_id": "dev-002", "name": "strange-switch", "mac": "00:11:22:33:44:66", "type": "usw",
            "downlink_table": [], "uplink": {"uplink_mac": "00:11:22:33:44:77", "uplink_remote_port": 1},
            "port_table": [
                {"port_idx": 1, "is_uplink": true, "aggregated_by": false},
                {"port_idx": 2, "is_uplink": false, "aggregated_by": false},
                {"port_idx": 3, "is_uplink": false, "aggregated_by": false},
                {"port_idx": 4, "is_uplink": false, "aggregated_by": false},
                {"port_idx": 7, "is_uplink": false, "aggregated_by": false}]},
        {"_id": "dev-003", "name": "example-gateway", "mac": "00:11:22:33:44:77", "type": "udm"}
    ]"#;
    const NETWORKS: &str = r#"[
        {"_id": "net-lan", "purpose": "corporate", "vlan_enabled": false, "vlan": 60},
        {"_id": "net-vlan10", "purpose": "corporate", "vlan_enabled": true, "vlan": 10, "external_id": "cccccccc-0000-4000-8000-000000000003"},
        {"_id": "net-vlan20", "purpose": "corporate", "vlan_enabled": true, "vlan": "20"},
        {"_id": "net-guest", "purpose": "guest", "vlan_enabled": true, "vlan": 30},
        {"_id": "net-only", "purpose": "vlan-only", "vlan_enabled": true, "vlan": 40},
        {"_id": "net-twin-1", "purpose": "corporate", "vlan_enabled": true, "vlan": 50},
        {"_id": "net-twin-2", "purpose": "corporate", "vlan_enabled": true, "vlan": 50},
        {"_id": "net-wan", "purpose": "wan", "vlan_enabled": false},
        {"_id": "net-server", "purpose": "remote-user-vpn", "vlan_enabled": false},
        {"_id": "net-client", "purpose": "vpn-client", "vlan_enabled": false},
        {"_id": "net-site", "purpose": "site-vpn", "vlan_enabled": false}
    ]"#;

    /// Names and values of a port setting in UniFi Network 10.6.109, taken from the source code of
    /// go-unifi v1.44.0 of 3 December 2026. Only the names that the tests send, no others pass.
    fn is_port_setting(name: &str, value: &Value) -> bool {
        let one_of = |words: &[&str]| words.iter().any(|word| value == word);
        match name {
            "port_idx" | "lag_idx" => value.is_u64(),
            "name" | "portconf_id" | "native_networkconf_id" => value.is_string(),
            "aggregate_members" | "port_security_mac_address" => value.is_array(),
            "tagged_networkconf_ids" | "excluded_networkconf_ids" => value
                .as_array()
                .is_some_and(|ids| ids.iter().all(Value::is_string)),
            "forward" => one_of(&["all", "native", "customize", "disabled"]),
            "tagged_vlan_mgmt" => one_of(&["auto", "block_all", "custom"]),
            "poe_mode" => one_of(&["auto", "off", "pasv24", "passthrough"]),
            "op_mode" => one_of(&[
                "switch",
                "mirror",
                "aggregate",
                "routed",
                "routed_aggregate",
            ]),
            "setting_preference" => one_of(&["auto", "manual"]),
            "stp_uplink" => value.is_boolean(),
            _ => false,
        }
    }

    async fn spawn_mock_unifi() -> String {
        spawn_mock_with_handle(MockHandle::new("11.1.65")).await.0
    }

    async fn spawn_mock_with_handle(handle: MockHandle) -> (String, MockHandle) {
        let app = Router::new()
            .fallback(any(mock_handler))
            .with_state(handle.clone());
        let extract = published(&handle.inner.lock().unwrap().version);
        (serve(checked(&extract, app)).await, handle)
    }

    async fn mock_handler(
        State(handle): State<MockHandle>,
        method: Method,
        uri: Uri,
        body: Bytes,
    ) -> Response {
        let path = uri.path().to_string();
        let parsed_body = if body.is_empty() {
            None
        } else {
            serde_json::from_slice::<Value>(&body).ok()
        };
        let request = RecordedRequest {
            method: method.as_str().to_string(),
            path: path.clone(),
            query: parse_query(uri.query()),
            body: parsed_body,
        };
        let fault = {
            let mut state = handle.inner.lock().unwrap();
            state.requests.push(request.clone());
            let faults = state.faults.get_mut(method.as_str());
            faults
                .filter(|_| {
                    let parts = ["/firewall/policies", "/device", "/networkconf"];
                    parts.iter().any(|part| path.contains(part))
                })
                .and_then(VecDeque::pop_front)
                .flatten()
        };
        let status = |code| StatusCode::from_u16(code).unwrap().into_response();
        if let Some(Fault::NotDone(code)) = fault {
            return status(code);
        }
        let answer = route_mock(&handle, method, &path, &request);
        match fault {
            Some(Fault::DoneBut(code)) => status(code),
            Some(Fault::Slow(millis)) => {
                tokio::time::sleep(Duration::from_millis(millis)).await;
                answer
            }
            _ => answer,
        }
    }

    fn route_mock(
        handle: &MockHandle,
        method: Method,
        path: &str,
        request: &RecordedRequest,
    ) -> Response {
        if let Some((_, id)) = path.split_once("/firewall/policies") {
            return firewall_mock(handle, method, id.trim_start_matches('/'), request);
        }
        let (mut state, body) = (handle.inner.lock().unwrap(), &request.body);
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
            ("GET", "/proxy/network/api/s/default/stat/device") => Json(json!({
                "data": state.devices
            }))
            .into_response(),
            ("PUT", "/proxy/network/api/s/default/rest/device/dev-001") => {
                let mut ports = body.as_ref().unwrap()["port_overrides"].clone();
                let settings = ports.as_array().into_iter().flatten();
                let mut settings = settings.flat_map(|port| port.as_object().unwrap());
                if !settings.all(|(name, value)| is_port_setting(name, value)) {
                    return StatusCode::BAD_REQUEST.into_response();
                }
                (state.on_store)(&mut ports);
                state.devices[0]["port_overrides"] = ports;
                (state.on_write)(&mut state.networks);
                Json(json!({ "meta": { "rc": "ok" } })).into_response()
            }
            ("GET", "/proxy/network/api/s/default/rest/networkconf") => {
                Json(json!({ "data": state.networks })).into_response()
            }
            ("GET", "/proxy/network/api/s/default/rest/portconf") => Json(json!({
                "data": [{ "_id": "prof-vlan10", "name": "VLAN10-Server" }, { "_id": "prof-other", "name": "Other" }]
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

    fn firewall_mock(
        handle: &MockHandle,
        method: Method,
        id: &str,
        request: &RecordedRequest,
    ) -> Response {
        let mut state = handle.inner.lock().unwrap();
        let not_found = (StatusCode::NOT_FOUND, Json(json!({ "error": "not found" })));
        let store = |state: &mut MockState, id: String, index: u32| {
            let mut stored = request.body.clone().unwrap();
            stored["id"] = json!(id);
            stored["index"] = json!(index);
            stored["metadata"] = json!({ "origin": "USER_DEFINED" });
            (state.on_store)(&mut stored);
            state.policies.insert(id, stored.clone());
            Json(stored).into_response()
        };
        match (method.as_str(), id) {
            ("GET", "") => {
                let number = |name: &str| {
                    let found = request.query.iter().find(|(n, _)| n == name);
                    found.map_or(25, |(_, v)| v.parse::<usize>().unwrap())
                };
                let mut all: Vec<Value> = state.policies.values().cloned().collect();
                all.sort_by_key(|p| p["id"].to_string());
                let (offset, limit) = (number("offset"), number("limit"));
                let data: Vec<Value> = all.iter().skip(offset).take(limit).cloned().collect();
                Json(json!({
                    "offset": offset, "limit": limit, "count": data.len(),
                    "totalCount": all.len(), "data": data
                }))
                .into_response()
            }
            ("POST", "") => {
                state.created += 1;
                let number = state.created;
                store(&mut state, format!("pol-created-{number}"), 10000 + number)
            }
            ("GET", id) => match state.policies.get(id) {
                Some(policy) => Json(policy.clone()).into_response(),
                None => not_found.into_response(),
            },
            ("PUT", id) if state.policies.contains_key(id) => {
                let index = state.policies[id]["index"].as_u64().unwrap() as u32;
                store(&mut state, id.to_string(), index)
            }
            ("DELETE", id) if state.policies.remove(id).is_some() => StatusCode::OK.into_response(),
            _ => not_found.into_response(),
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
            "source_zone_id": ZONE_A,
            "destination_zone_id": ZONE_B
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
        let (base, handle) = spawn_mock_with_handle(MockHandle::new("11.1.65")).await;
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
                "source_zone_id": ZONE_A,
                "destination_zone_id": ZONE_B
            }))
            .await
            .is_err());
        assert!(tool
            .call(json!({
                "name": "Bad Proto",
                "action_type": "ALLOW",
                "source_zone_id": ZONE_A,
                "destination_zone_id": ZONE_B,
                "ip_protocol": "SCTP"
            }))
            .await
            .is_err());
        assert!(tool
            .call(json!({
                "name": "Bad IP",
                "action_type": "ALLOW",
                "source_zone_id": ZONE_A,
                "destination_zone_id": ZONE_B,
                "source_ips": ["999.999.1.1/32"]
            }))
            .await
            .is_err());
        assert!(tool
            .call(json!({
                "name": "Bad Port",
                "action_type": "ALLOW",
                "source_zone_id": ZONE_A,
                "destination_zone_id": ZONE_B,
                "destination_ports": ["not-a-port"]
            }))
            .await
            .is_err());
        assert!(tool
            .call(json!({
                "name": "Bad Zone",
                "action_type": "ALLOW",
                "source_zone_id": "../zone",
                "destination_zone_id": ZONE_B
            }))
            .await
            .is_err());

        let created = tool
            .call(json!({
                "name": "Allow MCP Hub to gateway",
                "action_type": "ALLOW",
                "source_zone_id": ZONE_A,
                "destination_zone_id": ZONE_B,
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
        let (base, handle) = spawn_mock_with_handle(MockHandle::new("11.1.65")).await;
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
        let port =
            json!({ "port_idx": 2, "portconf_id": "prof-vlan10", "name": "lab-uplink-spare" });
        let mac = "00:11:22:33:44:55";
        assert_eq!(
            res,
            json!({ "device": "example-switch", "mac": mac, "port": port })
        );

        let events = read_audit_events(&audit_path);
        assert!(events
            .iter()
            .any(|e| e["tool"] == "update_switch_port" && e["outcome"] == "ok"));
        for event in events {
            assert_eq!(event["details"]["mac"], mac);
            assert_eq!(event["details"]["site_ref"], "default");
        }
        let _ = std::fs::remove_file(&audit_path);
    }

    fn port_args(number: u8, more: Value) -> Value {
        let mut args = more;
        args["device_name_or_mac"] = json!("example-switch");
        args["port_idx"] = json!(number);
        args
    }

    /// The gateway gets every value that the tool offers, next to the settings that are there.
    #[tokio::test]
    async fn each_setting_of_a_port_is_in_the_body() {
        let network = |args, id| (args, "native_networkconf_id", json!(id));
        let mut cases = vec![
            network(json!({ "native_vlan_id": 1 }), "net-lan"),
            network(json!({ "native_vlan_id": 10 }), "net-vlan10"),
            network(json!({ "native_vlan_id": 20 }), "net-vlan20"),
            network(json!({ "native_vlan_id": 30 }), "net-guest"),
            network(json!({ "native_vlan_id": 40 }), "net-only"),
            network(json!({ "native_network_id": "net-vlan10" }), "net-vlan10"),
            // the id that list_networks shows
            network(json!({ "native_network_id": NET }), "net-vlan10"),
            (
                json!({ "port_profile_id": "prof-other" }),
                "portconf_id",
                json!("prof-other"),
            ),
            (json!({ "port_name": "Door" }), "name", json!("Door")),
        ];
        let reg = registry_for("http://192.0.2.1".to_string());
        let schema = reg
            .get("update_switch_port")
            .unwrap()
            .definition()
            .input_schema;
        for (field, offered) in [
            ("forward", vec!["all", "native", "customize", "disabled"]),
            ("tagged_vlan_mgmt", vec!["auto", "block_all", "custom"]),
            ("poe_mode", vec!["auto", "off", "pasv24", "passthrough"]),
        ] {
            assert_eq!(schema["properties"][field]["enum"], json!(offered));
            cases.extend(
                offered
                    .iter()
                    .filter(|v| **v != "customize" && **v != "custom")
                    .map(|v| (json!({ field: v }), field, json!(v))),
            );
        }
        for (args, field, value) in cases {
            let handle = v11();
            let mut ports = handle.inner.lock().unwrap().devices[0]["port_overrides"].clone();
            let port = json!({ "port_idx": 2, field: value });
            ports.as_array_mut().unwrap().push(port.clone());
            let answer = call(&handle, "update_switch_port", port_args(2, args)).await;
            assert_eq!(answer.unwrap()["port"], port);
            let requests = handle.requests();
            let put = requests.iter().position(|r| r.method == "PUT").unwrap();
            assert_eq!(requests[put].body, Some(json!({ "port_overrides": ports })));
            // what somebody else changes before this read is not lost
            assert!(requests[put - 1].path.ends_with("/stat/device"));
        }
    }

    #[tokio::test]
    async fn what_a_port_gets_has_to_be_there_exactly_once() {
        for (args, words) in [
            (json!({ "native_vlan_id": 99 }), "0 LANs"),
            (json!({ "native_vlan_id": 60 }), "0 LANs"),
            (json!({ "native_vlan_id": 50 }), "2 LANs"),
            (
                json!({ "native_vlan_id": 20, "native_network_id": "net-vlan10" }),
                "0 LANs",
            ),
            (json!({ "native_network_id": "net-none" }), "0 LANs"),
            (json!({ "native_network_id": "net-wan" }), "0 LANs"),
            (json!({ "native_network_id": "net-server" }), "0 LANs"),
            (json!({ "native_network_id": "net-client" }), "0 LANs"),
            (json!({ "native_network_id": "net-site" }), "0 LANs"),
            (json!({ "port_profile_id": "prof-none" }), "no port profile"),
            (json!({ "reason": "lab" }), "nothing to change"),
        ] {
            let handle = v11();
            let result = call(&handle, "update_switch_port", port_args(2, args)).await;
            let error = result.unwrap_err();
            assert!(error.contains(words), "{words}: {error}");
            assert!(handle.writes().is_empty(), "{words}");
        }
    }

    #[tokio::test]
    async fn what_is_not_known_about_a_port_counts_as_a_no() {
        type Case = (u8, fn(&mut Value), &'static str);
        let cases: [Case; 10] = [
            (8, |_| {}, "0 ports with the number 8"),
            (
                2,
                |switch| switch["port_table"][1]["stp_uplink"] = json!("yes"),
                "does not say",
            ),
            (
                3,
                |switch| switch["port_overrides"][1]["stp_uplink"] = json!("yes"),
                "does not say",
            ),
            (
                2,
                |switch| {
                    let nobody = json!({ "op_mode": "aggregate", "aggregate_members": [2, 3] });
                    switch["port_overrides"]
                        .as_array_mut()
                        .unwrap()
                        .push(nobody);
                },
                "does not say",
            ),
            (2, |switch| switch["port_table"] = Value::Null, "0 ports"),
            (
                2,
                |switch| switch["port_table"][0]["port_idx"] = json!(2),
                "2 ports",
            ),
            (
                2,
                |switch| switch["port_table"][1]["is_uplink"] = Value::Null,
                "does not say",
            ),
            (
                2,
                |switch| switch["port_table"][1]["aggregated_by"] = Value::Null,
                "does not say",
            ),
            (
                2,
                |switch| switch["downlink_table"] = Value::Null,
                "does not say what hangs",
            ),
            (5, |_| {}, "change port 1 instead"),
        ];
        for (number, change, words) in cases {
            let handle = v11().edit_devices(|devices| change(&mut devices[0]));
            let args = port_args(number, json!({ "poe_mode": "off", "confirm_uplink": true }));
            let (error, outcome) = failed(&handle, "update_switch_port", args).await;
            assert!(error.contains(words), "{words}: {error}");
            assert_eq!(outcome, "blocked", "{words}");
            assert!(handle.writes().is_empty(), "{words}");
        }
    }

    #[tokio::test]
    async fn an_uplink_needs_the_confirm() {
        for field in ["is_uplink", "stp_uplink"] {
            let handle =
                v11().edit_devices(|devices| devices[0]["port_table"][1][field] = json!(true));
            let mut args = port_args(2, json!({ "poe_mode": "off" }));
            let (error, outcome) = failed(&handle, "update_switch_port", args.clone()).await;
            assert!(error.contains("confirm_uplink=true"), "{error}");
            assert_eq!(outcome, "blocked");
            assert!(handle.writes().is_empty());
            args["confirm_uplink"] = json!(true);
            call(&handle, "update_switch_port", args).await.unwrap();
        }
    }

    const LEAF: &str = "00:11:22:33:44:AA";

    /// What the switch says about a device on one of its ports.
    fn listed(port: Value) -> Value {
        json!([{ "mac": LEAF, "port_idx": port }])
    }

    fn leaf(kind: &str) -> Value {
        json!({ "_id": "dev-leaf", "name": "example-leaf", "mac": LEAF.to_lowercase(), "type": kind })
    }

    /// What the device itself says about its way to the switch.
    fn leaf_with_uplink(switch: &str, port: Value) -> Value {
        let mut leaf = leaf("uap");
        leaf["uplink"] = json!({ "uplink_mac": switch, "uplink_remote_port": port });
        leaf
    }

    /// It is switched off and says only where it was last.
    fn leaf_that_was_on(switch: &str, port: u8) -> Value {
        let mut leaf = leaf("uap");
        leaf["last_uplink"] = json!({ "uplink_mac": switch, "uplink_remote_port": port });
        leaf
    }

    /// The switch lists what hangs on its ports, and each device names its uplink. One of the two is
    /// enough. A device that nobody can place may hang here. The kind is only a word in the answer.
    #[tokio::test]
    async fn another_unifi_device_on_the_port_needs_the_confirm() {
        type Case = (u8, fn(&mut Vec<Value>), &'static str);
        const SWITCH: &str = "00:11:22:33:44:55";
        const OTHER: &str = "00:11:22:33:44:66";
        const NOWHERE: &str = "nobody says where";
        const NO_PORT: &str = "lists a device without its port";
        let needs_it: [Case; 35] = [
            (
                2,
                |all| {
                    all[0]["downlink_table"] = listed(json!(2));
                    all.push(leaf("usw"));
                },
                "another switch",
            ),
            (
                2,
                |all| {
                    all[0]["downlink_table"] = listed(json!(2));
                    all.push(leaf("uap"));
                },
                "another access point",
            ),
            (
                2,
                |all| {
                    all[0]["downlink_table"] = listed(json!(2));
                    all.push(leaf("ubb"));
                },
                "another UniFi device",
            ),
            // nobody knows this one
            (
                2,
                |all| all[0]["downlink_table"] = listed(json!(2)),
                "another UniFi device",
            ),
            (
                2,
                |all| all.push(leaf_with_uplink(SWITCH, json!(2))),
                "another access point",
            ),
            (
                2,
                |all| all[0]["downlink_table"] = json!([{ "port_idx": 2 }]),
                "another UniFi device",
            ),
            (
                2,
                |all| all.push(leaf_that_was_on(SWITCH, 2)),
                "another access point",
            ),
            (2, |all| all.push(leaf("usw")), NOWHERE),
            (
                2,
                |all| all.push(leaf_with_uplink("unknown", json!(2))),
                NOWHERE,
            ),
            (
                2,
                |all| all.push(leaf_with_uplink("00-11-22-33-44-55", json!(2))),
                "another access point",
            ),
            // it lists itself
            (
                2,
                |all| {
                    let mut leaf = leaf("usw");
                    leaf["downlink_table"] = listed(json!(1));
                    all.push(leaf);
                },
                NOWHERE,
            ),
            // it is on, so the last uplink is an old one
            (
                2,
                |all| {
                    let mut leaf = leaf_that_was_on(OTHER, 7);
                    leaf["uplink"] = json!({ "up": true });
                    all.push(leaf);
                },
                NOWHERE,
            ),
            // the answer names it, with its address if there is no name
            (
                2,
                |all| all.push(json!({ "mac": LEAF, "type": "uap" })),
                LEAF,
            ),
            // that one of the others has no address does not place it
            (
                2,
                |all| {
                    all.push(leaf("uap"));
                    let mut other = leaf_with_uplink(OTHER, json!(7));
                    other["mac"] = Value::Null;
                    all.push(other);
                },
                NOWHERE,
            ),
            // the switch lists it without a port that it has
            (
                2,
                |all| all[0]["downlink_table"] = listed(Value::Null),
                NO_PORT,
            ),
            (
                2,
                |all| all[0]["downlink_table"] = listed(json!("3")),
                NO_PORT,
            ),
            (
                2,
                |all| all[0]["downlink_table"] = listed(json!(99)),
                NO_PORT,
            ),
            // it names a port that is not there, on this switch and on the other one
            (
                2,
                |all| all.push(leaf_with_uplink(SWITCH, json!(99))),
                "without saying where",
            ),
            (
                2,
                |all| all.push(leaf_with_uplink(OTHER, json!(99))),
                NOWHERE,
            ),
            (
                2,
                |all| {
                    all[1]["downlink_table"] = listed(json!(99));
                    all.push(leaf("uap"));
                },
                NOWHERE,
            ),
            // one without an address stands above this switch, and another one is somewhere
            (
                2,
                |all| {
                    all[1]["mac"] = Value::Null;
                    all[1]["downlink_table"] = json!([{ "mac": SWITCH, "port_idx": 4 }]);
                    let mut leaf = leaf("uap");
                    leaf["mac"] = Value::Null;
                    all.push(leaf);
                },
                NOWHERE,
            ),
            // two with one address, two that name each other, and this switch behind these two
            (
                2,
                |all| all.extend([1, 2].map(|port| leaf_with_uplink(OTHER, json!(port)))),
                "two UniFi devices",
            ),
            (
                2,
                |all| {
                    all.push(leaf_with_uplink("00:11:22:33:44:BB", Value::Null));
                    let mut second = leaf_with_uplink(LEAF, Value::Null);
                    second["mac"] = json!("00:11:22:33:44:BB");
                    all.push(second);
                    all[0]["uplink"] = json!({ "uplink_mac": LEAF });
                },
                NOWHERE,
            ),
            // the record is no record
            (
                2,
                |all| {
                    let mut leaf = leaf_that_was_on(OTHER, 7);
                    leaf["uplink"] = json!("example");
                    all.push(leaf);
                },
                NOWHERE,
            ),
            // another port may belong to this one
            (
                2,
                |all| all[0]["port_table"][2]["aggregated_by"] = json!("2"),
                "which ports belong together",
            ),
            // it hangs on this switch, but where
            (
                2,
                |all| all.push(leaf_with_uplink(SWITCH, Value::Null)),
                "without saying where",
            ),
            (2, |all| all.push(leaf_with_uplink(LEAF, json!(1))), NOWHERE),
            (
                3,
                |all| all[0]["port_overrides"][1]["stp_uplink"] = json!(true),
                "the uplink of this switch",
            ),
            (
                2,
                |all| {
                    all[0]["downlink_table"] = listed(json!(2));
                    all.push(leaf("uci"));
                },
                "another UniFi device",
            ),
            // it stands above this switch and says that it hangs here all the same
            (
                2,
                |all| {
                    all[0]["uplink"] = json!({ "uplink_mac": OTHER, "uplink_remote_port": 3 });
                    all[1]["uplink"] = json!({ "uplink_mac": SWITCH, "uplink_remote_port": 2 });
                },
                "another switch",
            ),
            // a device that is not in the list may itself hang here
            (
                2,
                |all| all.push(leaf_with_uplink("00:11:22:33:44:99", json!(7))),
                NOWHERE,
            ),
            // it has an uplink now, and it is not the last one
            (
                2,
                |all| {
                    let mut leaf = leaf_that_was_on(OTHER, 7);
                    leaf["uplink"] = json!({ "uplink_mac": "unknown" });
                    all.push(leaf);
                },
                NOWHERE,
            ),
            (
                2,
                |all| {
                    let mut leaf = leaf("uap");
                    leaf["mac"] = Value::Null;
                    all.push(leaf);
                    all[1]["downlink_table"] = json!([{ "port_idx": 1 }]);
                },
                NOWHERE,
            ),
            // on a member of the aggregate, that only the table or only the settings name
            (
                4,
                |all| {
                    all[0]["port_table"][2]["aggregated_by"] = json!(4);
                    all[0]["downlink_table"] = listed(json!(3));
                },
                "another UniFi device",
            ),
            (
                4,
                |all| {
                    all[0]["port_overrides"][2]["aggregate_members"] = json!([4, 2]);
                    all[0]["downlink_table"] = listed(json!(2));
                },
                "another UniFi device",
            ),
        ];
        for (number, change, words) in needs_it {
            let handle = v11().edit_devices(change);
            let mut args = port_args(number, json!({ "poe_mode": "off" }));
            let (error, outcome) = failed(&handle, "update_switch_port", args.clone()).await;
            assert!(error.contains(words), "{words}: {error}");
            assert!(error.contains("confirm_uplink=true"), "{error}");
            assert_eq!(outcome, "blocked");
            assert!(handle.writes().is_empty());
            args["confirm_uplink"] = json!(true);
            call(&handle, "update_switch_port", args).await.unwrap();
        }
        let does_not: [fn(&mut Vec<Value>); 9] = [
            |all| all[0]["downlink_table"] = listed(json!(3)),
            |all| all.push(leaf_with_uplink(OTHER, json!(2))),
            |all| all.push(leaf_that_was_on(OTHER, 2)),
            // it hangs on the other one now
            |all| {
                let mut leaf = leaf_that_was_on(SWITCH, 2);
                leaf["uplink"] = json!({ "uplink_mac": OTHER, "uplink_remote_port": 7 });
                all.push(leaf);
            },
            // it does not say where, but the other switch does
            |all| {
                all[1]["downlink_table"] = listed(json!(7));
                all.push(leaf("uap"));
            },
            // the network starts on these
            |all| {
                for (at, kind) in ["ugw", "usg", "ucg", "udm", "uxg", "uci"]
                    .iter()
                    .enumerate()
                {
                    let mut gateway = leaf(kind);
                    gateway["mac"] = json!(format!("00:11:22:33:55:0{at}"));
                    all.push(gateway);
                }
            },
            // the router is of another make, and this switch hangs on the first one, or on the second
            |all| {
                all[0]["uplink"] = json!({ "uplink_mac": OTHER, "uplink_remote_port": 3 });
                all[1]["uplink"] = json!({ "uplink_mac": "00:11:22:33:44:99" });
            },
            |all| {
                all[0]["uplink"] = json!({ "uplink_mac": LEAF, "uplink_remote_port": 3 });
                all.push(leaf_with_uplink(OTHER, json!(4)));
                all[1]["uplink"] = Value::Null;
            },
            |all| {
                all[0]["downlink_table"] = listed(json!(3));
                all.push(leaf_with_uplink(SWITCH, Value::Null));
            },
        ];
        for change in does_not {
            let handle = v11().edit_devices(change);
            let args = port_args(2, json!({ "poe_mode": "off" }));
            call(&handle, "update_switch_port", args).await.unwrap();
        }
        let not_known: [fn(&mut Vec<Value>); 8] = [
            |all| all[0]["mac"] = Value::Null,
            |all| all[0]["downlink_table"] = Value::Null,
            |all| all[0]["port_overrides"][2]["aggregate_members"] = json!("4-5"),
            |all| all[0]["port_overrides"][2]["aggregate_members"] = json!([4, 99]),
            |all| all[0]["port_overrides"][2]["op_mode"] = json!("aggregate"),
            |all| all[0]["port_overrides"][2]["op_mode"] = json!("routed_aggregate"),
            |all| all[0]["port_overrides"][2]["aggregate_members"] = json!([4, "5"]),
            |all| all[0]["port_table"][2] = json!({ "aggregated_by": 4 }),
        ];
        for change in not_known {
            let handle = v11().edit_devices(change);
            let args = port_args(4, json!({ "poe_mode": "off", "confirm_uplink": true }));
            let (error, outcome) = failed(&handle, "update_switch_port", args).await;
            assert!(error.contains("does not say what hangs"), "{error}");
            assert_eq!(outcome, "blocked");
            assert!(handle.writes().is_empty());
        }
    }

    /// `custom` tags every LAN that is not excluded, so every other one is named.
    #[tokio::test]
    async fn a_port_tags_exactly_the_named_networks() {
        // the first and the last are the same network
        let tagged = json!({ "tagged_network_ids": [NET, "net-guest", "net-vlan10"] });
        let handle = v11().on_store(|ports| {
            // some versions keep only the excluded ones
            drop(
                ports[1]
                    .as_object_mut()
                    .unwrap()
                    .remove("tagged_networkconf_ids"),
            )
        });
        let args = port_args(3, tagged.clone());
        call(&handle, "update_switch_port", args.clone())
            .await
            .unwrap();
        let requests = handle.requests();
        let put = requests.iter().position(|r| r.method == "PUT").unwrap();
        assert!(requests[put - 1].path.ends_with("/stat/device"));
        let looks = |part: &[RecordedRequest]| {
            let looks = part.iter().filter(|r| r.path.ends_with("/networkconf"));
            looks.count()
        };
        // one look for all of them, and one after the write
        assert_eq!((looks(&requests[..put]), looks(&requests[put..])), (1, 1));
        let port = &handle.last_write_body()["port_overrides"][1];
        assert_eq!(
            *port,
            json!({ "port_idx": 3, "name": "Camera", "poe_mode": "auto", "setting_preference": "auto",
                "port_security_mac_address": [], "native_networkconf_id": "net-vlan20",
                "forward": "customize", "tagged_vlan_mgmt": "custom",
                "tagged_networkconf_ids": ["net-vlan10", "net-guest"],
                "excluded_networkconf_ids": ["net-lan", "net-only", "net-twin-1", "net-twin-2"] })
        );
        let again = call(&handle, "update_switch_port", args).await;
        assert!(again.unwrap_err().contains("nothing to change"));
        // an empty list tags nothing
        let none = port_args(3, json!({ "tagged_network_ids": [] }));
        call(&handle, "update_switch_port", none).await.unwrap();
        let excluded = &handle.last_write_body()["port_overrides"][1]["excluded_networkconf_ids"];
        assert_eq!(excluded.as_array().unwrap().len(), 6);

        let stored: [fn(&mut Value); 3] = [
            |ports| {
                drop(
                    ports[1]
                        .as_object_mut()
                        .unwrap()
                        .remove("excluded_networkconf_ids"),
                )
            },
            |ports| ports[1]["excluded_networkconf_ids"] = json!(["net-lan"]),
            |ports| ports[1]["tagged_networkconf_ids"] = json!(["net-guest"]),
        ];
        for change in stored {
            let handle = v11().on_store(change);
            let args = port_args(3, tagged.clone());
            let (error, _) = failed(&handle, "update_switch_port", args).await;
            assert!(error.contains("differ from the request: port 3"), "{error}");
        }
        // the only list of another port is gone
        let handle = v11()
            .edit_devices(|all| {
                all[0]["port_overrides"][2] =
                    json!({ "port_idx": 4, "tagged_networkconf_ids": ["net-guest"] })
            })
            .on_store(|ports| ports[2] = json!({ "port_idx": 4 }));
        let (error, _) = failed(&handle, "update_switch_port", port_args(3, tagged)).await;
        assert!(error.contains("differ from the request: port 4"), "{error}");
    }

    /// The settings of port 1 name port 5, the table of the switch does not know it yet.
    #[tokio::test]
    async fn a_member_of_an_aggregate_is_changed_at_its_lead() {
        for (mode, is_member) in [("aggregate", true), ("switch", false)] {
            let handle = v11().edit_devices(|all| {
                all[0]["port_table"][4]["aggregated_by"] = json!(false);
                all[0]["port_overrides"][0]["op_mode"] = json!(mode);
            });
            let args = port_args(5, json!({ "poe_mode": "off", "confirm_uplink": true }));
            match call(&handle, "update_switch_port", args).await {
                Err(error) => assert!(is_member && error.contains("change port 1 instead")),
                Ok(_) => assert!(!is_member),
            }
            assert_eq!(handle.writes().len(), usize::from(!is_member));
        }
    }

    /// The lists of a custom port belong to its native network and to both of its modes.
    #[tokio::test]
    async fn a_custom_port_is_changed_together_with_its_list() {
        let tagged = json!({ "tagged_network_ids": ["net-guest"] });
        for (args, is_fine) in [
            (json!({ "native_vlan_id": 10 }), false),
            (json!({ "forward": "all" }), false),
            (json!({ "forward": "native" }), false),
            (json!({ "tagged_vlan_mgmt": "auto" }), false),
            (json!({ "tagged_vlan_mgmt": "block_all" }), false),
            (
                json!({ "native_vlan_id": 10, "tagged_network_ids": ["net-guest"] }),
                true,
            ),
            (
                json!({ "forward": "native", "tagged_vlan_mgmt": "block_all" }),
                true,
            ),
            (json!({ "forward": "disabled" }), true),
            (json!({ "poe_mode": "off" }), true),
        ] {
            let handle = v11();
            call(&handle, "update_switch_port", port_args(3, tagged.clone()))
                .await
                .unwrap();
            let result = call(&handle, "update_switch_port", port_args(3, args.clone())).await;
            assert_eq!(result.is_ok(), is_fine, "{args}: {result:?}");
            assert!(
                is_fine
                    || result
                        .unwrap_err()
                        .contains("name them in tagged_network_ids")
            );
            assert_eq!(handle.writes().len(), 1 + usize::from(is_fine), "{args}");
        }
    }

    /// The port stores ids. What they stand for has to be the same before and after the write.
    #[tokio::test]
    async fn a_network_that_changes_during_the_write_is_told() {
        let tagged = json!({ "tagged_network_ids": ["net-guest"] });
        let changes: [fn(&mut Vec<Value>); 7] = [
            |all| all.push(json!({ "_id": "net-late", "purpose": "corporate" })),
            |all| all.push(json!({ "_id": "net-late", "purpose": "example-new-kind" })),
            |all| all.push(json!({ "purpose": "corporate" })),
            |all| all[3]["vlan"] = json!(31),
            |all| all[3]["vlan_enabled"] = json!(false),
            |all| all[3]["purpose"] = json!("wan"),
            |all| drop(all.remove(3)),
        ];
        for args in [tagged.clone(), json!({ "native_vlan_id": 10 })] {
            let mut handles = changes.map(|change| v11().on_write(change)).to_vec();
            let not_read_again = [None, None, None, Some(Fault::NotDone(500))];
            handles.push(v11().faults("GET", &not_read_again));
            for handle in handles {
                let args = port_args(3, args.clone());
                let (error, outcome) = failed(&handle, "update_switch_port", args).await;
                assert!(error.contains("the settings are stored, but"), "{error}");
                assert!(error.contains("not certain what the port carries"));
                assert_eq!(outcome, "error");
                assert_eq!(handle.writes().len(), 1);
            }
        }
        // an internet line is no LAN, and a call without a network does not look at them
        let handle = v11().on_write(|all| all.push(json!({ "_id": "net-dsl", "purpose": "wan" })));
        call(&handle, "update_switch_port", port_args(3, tagged))
            .await
            .unwrap();
        let handle = v11().on_write(|all| drop(all.remove(3)));
        let args = port_args(3, json!({ "poe_mode": "off" }));
        call(&handle, "update_switch_port", args).await.unwrap();
    }

    #[tokio::test]
    async fn no_port_is_tagged_with_something_that_is_not_known() {
        let guest = json!({ "tagged_network_ids": ["net-guest"] });
        for (number, args, words) in [
            (
                3,
                json!({ "forward": "customize" }),
                "need tagged_network_ids",
            ),
            (
                3,
                json!({ "tagged_vlan_mgmt": "custom" }),
                "need tagged_network_ids",
            ),
            (3, json!({ "tagged_network_ids": ["net-none"] }), "0 LANs"),
            (3, json!({ "tagged_network_ids": ["net-wan"] }), "0 LANs"),
            (
                3,
                json!({ "tagged_network_ids": ["net-vlan20"] }),
                "stays untagged",
            ),
            (
                3,
                json!({ "tagged_network_ids": ["net-guest"], "forward": "all" }),
                "goes with forward=customize",
            ),
            (
                3,
                json!({ "tagged_network_ids": ["net-guest"], "tagged_vlan_mgmt": "block_all" }),
                "goes with tagged_vlan_mgmt=custom",
            ),
            (
                3,
                json!({ "tagged_network_ids": vec!["net-guest"; 201] }),
                "at most 200",
            ),
            (2, guest.clone(), "no native network"),
        ] {
            let handle = v11();
            let result = call(&handle, "update_switch_port", port_args(number, args)).await;
            let error = result.unwrap_err();
            assert!(error.contains(words), "{words}: {error}");
            assert!(handle.writes().is_empty(), "{words}");
        }
        type Case = (fn(&mut Vec<Value>), Value, &'static str);
        let networks: [Case; 9] = [
            (|all| all[3]["vlan"] = Value::Null, guest.clone(), "0 LANs"),
            (|all| all[3]["vlan"] = json!("abc"), guest.clone(), "0 LANs"),
            (
                |all| all[3]["vlan_enabled"] = Value::Null,
                guest.clone(),
                "0 LANs",
            ),
            (
                |all| all[0]["_id"] = Value::Null,
                guest.clone(),
                "without an id",
            ),
            (
                |all| all[0]["_id"] = json!(""),
                guest.clone(),
                "without an id",
            ),
            (
                |all| all[0]["_id"] = Value::Null,
                json!({ "native_vlan_id": 1 }),
                "without an id",
            ),
            (
                |all| all.push(all[0].clone()),
                guest.clone(),
                "lists a network twice",
            ),
            (
                |all| all[0]["purpose"] = json!("example-new-kind"),
                guest.clone(),
                "not known here",
            ),
            (
                |all| all[0]["purpose"] = Value::Null,
                guest.clone(),
                "not known here",
            ),
        ];
        for (change, args, words) in networks {
            let handle = v11().edit_networks(change);
            let result = call(&handle, "update_switch_port", port_args(3, args)).await;
            let error = result.unwrap_err();
            assert!(error.contains(words), "{words}: {error}");
            let is_said = error.contains("nothing was sent") || words == "0 LANs";
            assert!(is_said && handle.writes().is_empty(), "{error}");
        }
        let handle = v11().edit_devices(|all| {
            all[0]["port_overrides"][1]["native_networkconf_id"] = json!("net-gone");
        });
        let result = call(&handle, "update_switch_port", port_args(3, guest)).await;
        assert!(result.unwrap_err().contains("no native network"));
        assert!(handle.writes().is_empty());
    }

    #[tokio::test]
    async fn a_port_has_a_profile_or_vlan_settings() {
        for (number, args, is_fine) in [
            (4, json!({ "native_vlan_id": 10 }), false),
            (4, json!({ "forward": "disabled" }), false),
            (4, json!({ "tagged_vlan_mgmt": "auto" }), false),
            (3, json!({ "port_profile_id": "prof-other" }), false),
            (
                2,
                json!({ "port_profile_id": "prof-other", "native_vlan_id": 10 }),
                false,
            ),
            (4, json!({ "port_profile_id": "prof-other" }), true),
            (4, json!({ "poe_mode": "off", "port_name": "Door" }), true),
        ] {
            let handle = v11();
            let args = port_args(number, args);
            let result = call(&handle, "update_switch_port", args.clone()).await;
            assert_eq!(result.is_ok(), is_fine, "{args}: {result:?}");
            assert_eq!(handle.writes().len(), usize::from(is_fine), "{args}");
        }
        // an empty list is no setting
        let handle = v11().edit_devices(|all| {
            all[0]["port_overrides"][2]["excluded_networkconf_ids"] = json!([]);
        });
        let args = port_args(4, json!({ "poe_mode": "off" }));
        call(&handle, "update_switch_port", args).await.unwrap();
    }

    #[tokio::test]
    async fn a_port_change_reports_what_is_stored() {
        use Fault::{DoneBut, NotDone};
        let nothing_read = [None, Some(NotDone(500))];
        let cases: [(MockHandle, Option<(&str, &str)>); 8] = [
            (v11().faults("PUT", &[Some(DoneBut(504))]), None),
            // it drops what is empty and adds a field
            (
                v11().on_store(|ports| {
                    ports[1] = json!({
                        "port_idx": 3, "poe_mode": "off", "forward": "native", "tagged_vlan_mgmt": "block_all",
                        "native_networkconf_id": "net-vlan20", "setting_preference": "auto", "isolation": false
                    })
                }),
                None,
            ),
            // a clear no needs no look
            (
                v11()
                    .faults("PUT", &[Some(NotDone(400))])
                    .faults("GET", &nothing_read),
                Some(("upstream HTTP 400: Bad Request", "error")),
            ),
            (
                v11().faults("PUT", &[Some(NotDone(504))]),
                Some(("not changed so far: upstream HTTP 504", "unknown")),
            ),
            (
                v11().faults("PUT", &[Some(NotDone(200))]),
                Some(("not changed so far: the gateway answered without", "unknown")),
            ),
            (
                v11().faults("GET", &nothing_read),
                Some(("not certain whether the port was changed", "unknown")),
            ),
            (
                v11().on_store(|ports| ports[1]["poe_mode"] = json!("auto")),
                Some((
                    r#"differ from the request: port 3: sent poe_mode="off", stored poe_mode="auto""#,
                    "error",
                )),
            ),
            (
                v11().on_store(|ports| drop(ports.as_array_mut().unwrap().pop())),
                Some(("port 4: no settings are stored", "error")),
            ),
        ];
        for (handle, expected) in cases {
            let args = port_args(3, json!({ "poe_mode": "off", "port_name": "" }));
            let Some((words, logged)) = expected else {
                let stored = call(&handle, "update_switch_port", args).await.unwrap();
                assert_eq!(stored["port"]["poe_mode"], "off");
                assert!(stored["port"].get("setting_preference").is_none());
                continue;
            };
            let (error, outcome) = failed(&handle, "update_switch_port", args).await;
            assert!(error.contains(words), "{words}: {error}");
            assert_eq!(outcome, logged, "{words}");
        }
    }

    #[tokio::test]
    async fn two_ports_at_the_same_time_keep_both_changes() {
        let handle = v11();
        let (base, _) = spawn_mock_with_handle(handle.clone()).await;
        let reg = registry_for(base);
        let update = reg.get("update_switch_port").unwrap();
        let (a, b) = tokio::join!(
            update.call(port_args(3, json!({ "poe_mode": "off" }))),
            update.call(port_args(4, json!({ "poe_mode": "off" }))),
        );
        assert!(a.is_ok() && b.is_ok());
        let ports = handle.inner.lock().unwrap().devices[0]["port_overrides"].clone();
        assert_eq!(
            (&ports[1]["poe_mode"], &ports[2]["poe_mode"]),
            (&json!("off"), &json!("off"))
        );
    }

    /// The caller is gone and the server stops, but the change and its line come first.
    #[tokio::test]
    async fn a_port_change_that_has_started_comes_to_its_end() {
        let handle = v11().faults("PUT", &[Some(Fault::Slow(300))]);
        let (base, _) = spawn_mock_with_handle(handle.clone()).await;
        let path = test_audit_path("port-end");
        let audit = AuditLogger::with_file(SERVICE_NAME, path.clone());
        let client = UniFiClient::new_for_test_with_audit(base, "example-unifi-key", audit);
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, Arc::new(client));
        let update = reg.get("update_switch_port").unwrap();
        let sent = async {
            while handle.writes().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::select! {
            _ = update.call(port_args(2, json!({ "poe_mode": "off" }))) => panic!("not cut off"),
            () = sent => {}
        }
        tools::finish_writes().await;
        assert_eq!(read_audit_events(&path)[0]["outcome"], "ok");
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn a_switch_is_never_guessed() {
        let named = |name: &str| {
            let mut args = port_args(2, json!({ "poe_mode": "off" }));
            args["device_name_or_mac"] = json!(name);
            args
        };
        for (name, wanted, words) in [
            (
                "Example-Switch",
                "example-switch",
                "00:11:22:33:44:55, 00:11:22:33:44:66",
            ),
            ("", " ", "Switch not found"),
        ] {
            let handle = v11().edit_devices(|devices| devices[1]["name"] = json!(name));
            for tool in ["list_switch_ports", "update_switch_port"] {
                let error = call(&handle, tool, named(wanted)).await.unwrap_err();
                assert!(error.contains(words), "{tool}: {error}");
            }
            assert!(handle.writes().is_empty());
            let by_mac = named("00-11-22-33-44-55");
            call(&handle, "update_switch_port", by_mac).await.unwrap();
        }
    }

    /// The call replaces the settings of all ports, so without the others it would delete them.
    #[tokio::test]
    async fn no_port_is_changed_without_the_settings_of_the_others() {
        let port =
            json!({ "device_name_or_mac": "strange-switch", "port_idx": 2, "poe_mode": "off" });
        for handle in [v11(), v11().faults("GET", &[Some(Fault::NotDone(500))])] {
            let result = call(&handle, "update_switch_port", port.clone()).await;
            assert!(result.unwrap_err().contains("nothing was sent"));
            assert!(handle.writes().is_empty());
        }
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

    /// Answers of the Integration API hold every published field. The other two have no published
    /// format, so here are the fields that matter and the places where they hold secrets.
    fn marked_answer(version: &str, path: &str) -> Value {
        if path.starts_with("/proxy/network/integration") {
            let mut answer = example_answer(&published(version), path);
            if path.ends_with("/firewall/policies") {
                answer["totalCount"] = json!(1);
                answer["data"][0]["metadata"]["origin"] = json!("USER_DEFINED");
            }
            // The core takes out every field that names a key.
            if path.ends_with("/wifi/broadcasts") {
                answer["data"][0]["securityConfiguration"]["presharedKeyNetworkIds"] =
                    json!(MARKER);
            }
            return answer;
        }
        let row = match path.rsplit('/').next().unwrap() {
            "device" => json!({
                "name": "example-switch",
                "x_authkey": MARKER,
                "port_table": [{
                    "port_idx": 1, "up": true, "is_uplink": true, "poe_mode": "auto",
                    "tagged_vlan_mgmt": "block_all", "excluded_networkconf_ids": ["net-9"],
                    "last_connection": { "mac": "aa:bb:cc:dd:ee:ff", "ip": "192.0.2.7" }
                }],
                "port_overrides": [{
                    "port_idx": 1, "op_mode": "mirror", "mirror_port_idx": 3,
                    "tagged_vlan_mgmt": "custom", "excluded_networkconf_ids": ["net-9"]
                }]
            }),
            "portconf" => json!({
                "_id": "prof-1", "name": "IoT", "forward": "customize",
                "tagged_vlan_mgmt": "custom", "excluded_networkconf_ids": ["net-9"]
            }),
            "networkconf" => json!({
                "_id": "net-1", "name": "VPN", "purpose": "vpn-client", "vlan": 10,
                "ip_subnet": "192.0.2.1/24",
                "x_wireguard_private_key": MARKER,
                "wireguard_client_preshared_key": MARKER,
                "wireguard_client_configuration_file": format!("PrivateKey = {MARKER}"),
                "openvpn_configuration": format!("auth-user-pass {MARKER}")
            }),
            "user" => json!({
                "_id": "usr-1", "mac": "aa:bb:cc:dd:ee:ff", "name": "tv", "use_fixedip": true,
                "fixed_ip": "192.0.2.20", "blocked": true, "local_dns_record_enabled": false
            }),
            "hosts" => json!({
                "id": "host-1", "type": "console", "isBlocked": false,
                "userData": { "link": MARKER },
                "reportedState": { "name": "gw", "state": "connected", "wans": [{ "login": MARKER }] }
            }),
            "5m" => json!({
                "metricType": "5m",
                "periods": [{ "metricTime": "2026-01-01T00:00:00Z", "data": { "wan": { "avgLatency": 5 } } }]
            }),
            _ => panic!("no answer for {path}"),
        };
        json!({ "data": [row] })
    }

    #[tokio::test]
    async fn read_tools_show_every_published_field_and_no_secret() {
        // Here any name passes: the parts of a rule, and the numbers of an internet line.
        const WHOLE: &[&str] = &[
            "action",
            "source",
            "destination",
            "ipProtocolScope",
            "schedule",
            "sourceFilter",
            "destinationFilter",
            "enforcingDeviceFilter",
            "wan",
        ];
        for (version, answer) in [
            (
                "10.2.105",
                (|path| marked_answer("10.2.105", path)) as fn(&str) -> Value,
            ),
            ("11.1.65", |path| marked_answer("11.1.65", path)),
        ] {
            let more = json!({
                "site_id": "s", "site_ref": "default", "duration": "24h",
                "begin_timestamp": "2026-12-23T00:00:00Z", "end_timestamp": "2026-12-24T00:00:00Z"
            });
            let extract = published(version);
            let upstream = MarkedUpstream::spawn_checked(answer, WHOLE, &extract, more).await;
            let mut reg = ToolRegistry::new();
            let client = UniFiClient::new_for_test_with_cloud(upstream.base.clone());
            tools::register_all(&mut reg, Arc::new(client));
            let switch = json!({ "device_name_or_mac": "example-switch" });
            let calls = [
                ("list_consoles", json!({}), Some("")),
                ("list_sites", json!({}), Some("/data")),
                ("list_devices", json!({}), Some("")),
                ("get_device_details", json!({ "device_id": "d" }), Some("")),
                ("get_device_stats", json!({ "device_id": "d" }), Some("")),
                ("list_clients", json!({}), Some("")),
                ("get_client_details", json!({ "client_id": "c" }), Some("")),
                ("list_networks", json!({}), Some("")),
                ("list_wifi_broadcasts", json!({}), Some("")),
                ("list_firewall_zones", json!({}), Some("")),
                ("list_firewall_policies", json!({}), Some("")),
                (
                    "list_firewall_policies",
                    json!({ "user_defined_only": true }),
                    Some("/data"),
                ),
                ("get_firewall_policy", json!({ "policy_id": "p" }), Some("")),
                ("list_acl_rules", json!({}), Some("")),
                ("list_dns_policies", json!({}), Some("")),
                ("list_traffic_matching_lists", json!({}), Some("")),
                ("list_vpn_and_wans", json!({}), Some("")),
                ("get_isp_metrics", json!({}), Some("")),
                (
                    "list_switch_ports",
                    switch.clone(),
                    Some("/data/0/port_table"),
                ),
                ("list_switch_ports", switch, Some("/data/0/port_overrides")),
                ("list_port_profiles", json!({}), Some("/data")),
                ("list_known_clients", json!({}), Some("/data")),
            ];
            assert_answers(&reg, &upstream, &calls).await;
        }
    }

    #[tokio::test]
    async fn no_firewall_write_on_an_old_or_unreadable_version() {
        for (version, words) in [
            ("10.1.85", "older than 10.2"),
            ("9.5.21", "older than 10.2"),
            ("unknown", "could not be read"),
            ("", "could not be read"),
        ] {
            for (tool, args) in [
                ("create_firewall_policy", base_create()),
                (
                    "update_firewall_policy",
                    json!({ "policy_id": "user-1", "enabled": false }),
                ),
                ("delete_firewall_policy", json!({ "policy_id": "user-1" })),
            ] {
                let handle = MockHandle::new(version);
                let error = call(&handle, tool, args).await.unwrap_err();
                assert!(error.contains(words), "{tool} on {version:?}: {error}");
                assert!(handle.writes().is_empty(), "{tool} on {version:?}");
            }
        }
    }

    async fn create_and_body(args: Value) -> (Value, Value, MockHandle) {
        let (base, handle) = spawn_mock_with_handle(MockHandle::new("11.1.65")).await;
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
        args["source_zone_id"] = json!(NET);
        let (_, body, _) = create_and_body(args).await;
        assert_eq!(body["source"]["zoneId"], NET);
    }

    #[tokio::test]
    async fn create_field_destination_zone_id_is_in_the_body() {
        let mut args = base_create();
        args["destination_zone_id"] = json!(NET);
        let (_, body, _) = create_and_body(args).await;
        assert_eq!(body["destination"]["zoneId"], NET);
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
        args["source_network_ids"] = json!([NET]);
        let (_, body, _) = create_and_body(args).await;
        assert_eq!(body["source"]["trafficFilter"]["type"], "NETWORK");
        assert_eq!(
            body["source"]["trafficFilter"]["networkFilter"]["networkIds"][0],
            NET
        );
        assert_eq!(
            body["source"]["trafficFilter"]["networkFilter"]["matchOpposite"],
            false
        );
    }

    #[tokio::test]
    async fn create_field_destination_network_ids_is_in_the_body() {
        let mut args = base_create();
        args["destination_network_ids"] = json!([NET]);
        let (_, body, _) = create_and_body(args).await;
        assert_eq!(
            body["destination"]["trafficFilter"]["networkFilter"]["networkIds"][0],
            NET
        );
    }

    #[tokio::test]
    async fn create_field_source_ports_is_in_the_body() {
        let mut args = base_create();
        args["source_ports"] = json!(["443"]);
        args["ip_protocol"] = json!("TCP");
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
        args["ip_protocol"] = json!("UDP");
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
            "UDP"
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
        let (base, handle) = spawn_mock_with_handle(MockHandle::new("11.1.65")).await;
        let reg = registry_for(base);
        let mut args = base_create();
        args["site_id"] = json!(NET);
        reg.get("create_firewall_policy")
            .unwrap()
            .call(args)
            .await
            .unwrap();
        assert!(handle.requests().iter().any(|r| {
            r.method == "POST"
                && r.path == format!("/proxy/network/integration/v1/sites/{NET}/firewall/policies")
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
        let (base, handle) = spawn_mock_with_handle(MockHandle::new("11.1.65")).await;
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
        let (base, handle) = spawn_mock_with_handle(MockHandle::new("11.1.65")).await;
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
        let (base, handle) = spawn_mock_with_handle(MockHandle::new("11.1.65")).await;
        let reg = registry_for(base);
        reg.get("update_firewall_policy")
            .unwrap()
            .call(json!({ "policy_id": "user-1", "site_id": NET, "name": "Site proof" }))
            .await
            .unwrap();
        assert!(handle.requests().iter().any(|r| {
            r.method == "PUT"
                && r.path
                    .contains(&format!("/sites/{NET}/firewall/policies/user-1"))
        }));
    }

    #[tokio::test]
    async fn update_field_confirm_protected_allows_protected_policy() {
        let (base, handle) = spawn_mock_with_handle(MockHandle::new("11.1.65")).await;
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
            update_and_body(json!({ "policy_id": "user-1", "enabled": false, "reason": "lab" }))
                .await;
        assert!(body.get("reason").is_none());
    }

    #[tokio::test]
    async fn delete_field_policy_id_is_in_the_path() {
        let (base, handle) = spawn_mock_with_handle(MockHandle::new("11.1.65")).await;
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
        let (base, handle) = spawn_mock_with_handle(MockHandle::new("11.1.65")).await;
        let reg = registry_for(base);
        reg.get("delete_firewall_policy")
            .unwrap()
            .call(json!({ "policy_id": "user-1", "site_id": NET }))
            .await
            .unwrap();
        assert!(handle.requests().iter().any(|r| r.method == "DELETE"
            && r.path
                .contains(&format!("/sites/{NET}/firewall/policies/user-1"))));
    }

    #[tokio::test]
    async fn delete_field_confirm_protected_allows_protected_policy() {
        let (base, handle) = spawn_mock_with_handle(MockHandle::new("11.1.65")).await;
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
        let (base, handle) = spawn_mock_with_handle(MockHandle::new("11.1.65")).await;
        let reg = registry_for(base);
        reg.get("delete_firewall_policy")
            .unwrap()
            .call(json!({ "policy_id": "user-1", "reason": "lab change" }))
            .await
            .unwrap();
        assert!(handle.requests().iter().any(|r| r.method == "DELETE"));
    }

    async fn call(handle: &MockHandle, tool: &str, args: Value) -> Result<Value, String> {
        let (base, _) = spawn_mock_with_handle(handle.clone()).await;
        let reg = registry_for(base);
        let answer = reg.get(tool).unwrap().call(args).await;
        answer.map_err(|e| e.to_string())
    }

    /// The error of a call and its outcome in the audit log.
    async fn failed(handle: &MockHandle, tool: &str, args: Value) -> (String, Value) {
        static RUNS: AtomicU64 = AtomicU64::new(0);
        let run = RUNS.fetch_add(1, Ordering::Relaxed);
        let path = test_audit_path(&format!("firewall-failed-{run}"));
        let (base, _) = spawn_mock_with_handle(handle.clone()).await;
        let audit = AuditLogger::with_file(SERVICE_NAME, path.clone());
        let client = UniFiClient::new_for_test_with_audit(base, "example-unifi-key", audit);
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, Arc::new(client));
        let answer = reg.get(tool).unwrap().call(args).await;
        let events = read_audit_events(&path);
        let _ = std::fs::remove_file(&path);
        let error = answer.unwrap_err().to_string();
        assert!(events[0]["details"]["error"] == error, "{tool}");
        (error, events[0]["outcome"].clone())
    }

    fn create_with(more: Value) -> Value {
        let mut args = base_create();
        for (key, value) in more.as_object().unwrap() {
            args[key] = value.clone();
        }
        args
    }

    fn v11() -> MockHandle {
        MockHandle::new("11.1.65")
    }

    #[tokio::test]
    async fn a_new_policy_is_compared_before_it_is_switched_on() {
        let handle = v11();
        let stored = call(&handle, "create_firewall_policy", base_create())
            .await
            .unwrap();
        assert_eq!(stored["enabled"], true);
        let sent: Vec<(String, Value)> = handle
            .requests()
            .into_iter()
            .filter(|r| r.path.contains("/firewall/policies"))
            .map(|r| {
                (
                    r.method,
                    r.body.map_or(Value::Null, |b| b["enabled"].clone()),
                )
            })
            .collect();
        let sent: Vec<(&str, &Value)> = sent.iter().map(|(m, b)| (m.as_str(), b)).collect();
        assert_eq!(
            sent,
            [
                ("GET", &Value::Null), // the names that exist
                ("POST", &json!(false)),
                ("GET", &Value::Null),
                ("PUT", &json!(true)),
                ("GET", &Value::Null),
            ]
        );
    }

    #[tokio::test]
    async fn a_policy_that_is_stored_differently_is_never_active() {
        let changes: [fn(&mut Value); 9] = [
            |p| p["connectionStateFilter"] = json!(["INVALID"]),
            |p| p["ipsecFilter"] = json!("MATCH_ENCRYPTED"),
            |p| p["schedule"] = json!({ "mode": "EVERY_DAY" }),
            |p| p["somethingNew"] = json!({ "limit": 1 }),
            |p| p["action"]["type"] = json!("BLOCK"),
            |p| p["ipProtocolScope"]["ipVersion"] = json!("IPV6"),
            |p| p["source"]["zoneId"] = json!(NET),
            |p| p["source"]["trafficFilter"] = json!({ "type": "MAC_ADDRESS" }),
            |p| p["destination"] = json!({ "zoneId": ZONE_B }),
        ];
        for change in changes {
            let handle = v11().on_store(change);
            let args = create_with(json!({ "destination_ips": ["192.0.2.7"] }));
            let error = call(&handle, "create_firewall_policy", args)
                .await
                .unwrap_err();
            let stored = handle.policy("pol-created-1");
            assert_eq!(stored["enabled"], false, "{error}");
            assert!(error.contains("policy pol-created-1 is stored, but differs"));
            assert!(error.contains("switched off"), "{error}");
            assert_eq!(handle.writes().len(), 1, "{error}");
        }
    }

    #[tokio::test]
    async fn the_stored_policy_decides_not_the_answer() {
        use Fault::{DoneBut, NotDone};
        let create = "create_firewall_policy";
        let (off, on) = (Some(json!(false)), Some(json!(true)));
        type Case = (MockHandle, Result<(), &'static str>, Option<Value>);
        let cases: [Case; 10] = [
            // the answer to the POST is lost, the policy is there
            (
                v11().faults("POST", &[Some(DoneBut(504))]),
                Ok(()),
                on.clone(),
            ),
            (
                v11().faults("POST", &[Some(NotDone(504))]),
                Err("nothing was stored"),
                None,
            ),
            // the list after it cannot be read either
            (
                v11()
                    .faults("POST", &[Some(DoneBut(504))])
                    .faults("GET", &[None, Some(NotDone(500))]),
                Err("not certain whether the policy is stored"),
                off.clone(),
            ),
            // the first and the second read-back fail
            (
                v11().faults("GET", &[None, Some(NotDone(500))]),
                Err("pol-created-1 is stored, but could not be read back"),
                off.clone(),
            ),
            (
                v11().faults("GET", &[None, None, Some(NotDone(500))]),
                Err("It may be active already"),
                on.clone(),
            ),
            // switching on
            (v11().faults("PUT", &[Some(DoneBut(504))]), Ok(()), on),
            (
                v11().faults("PUT", &[Some(NotDone(500))]),
                Err("still switched off"),
                off.clone(),
            ),
            // the gateway says yes and does nothing
            (
                v11().faults("POST", &[Some(NotDone(200))]),
                Err("nothing was stored so far: the gateway answered without an error"),
                None,
            ),
            (
                v11().faults("PUT", &[Some(NotDone(200))]),
                Err("still switched off"),
                off,
            ),
            // it changes the policy when it is switched on
            (
                v11().on_store(|p| {
                    if p["enabled"] == true {
                        p["connectionStateFilter"] = json!(["NEW"]);
                    }
                }),
                Err("connectionStateFilter: sent nothing, stored [\"NEW\"]. It was switched off again."),
                Some(json!(false)),
            ),
        ];
        for (handle, expected, enabled) in cases {
            let result = call(&handle, create, base_create()).await;
            match (&result, expected) {
                (Ok(_), Ok(())) => {}
                (Err(error), Err(words)) => assert!(error.contains(words), "{words}: {error}"),
                _ => panic!("{expected:?}, got {result:?}"),
            }
            let state = handle.inner.lock().unwrap();
            let stored = state.policies.get("pol-created-1");
            assert_eq!(
                stored.map(|p| p["enabled"].clone()),
                enabled,
                "{expected:?}"
            );
            assert_eq!(state.created, u32::from(enabled.is_some()));
        }
    }

    #[tokio::test]
    async fn the_same_call_twice_makes_one_policy() {
        let handle = v11();
        // more policies than one page of the list
        for i in 0..450 {
            let policy = sample_policy(&format!("a-{i}"), "Other", Some("USER_DEFINED"));
            let mut state = handle.inner.lock().unwrap();
            state.policies.insert(format!("a-{i}"), policy);
        }
        call(&handle, "create_firewall_policy", base_create())
            .await
            .unwrap();
        let error = call(&handle, "create_firewall_policy", base_create())
            .await
            .unwrap_err();
        assert!(error.contains("pol-created-1 already has this name"));
        let other_zones = create_with(json!({ "source_zone_id": ZONE_B }));
        call(&handle, "create_firewall_policy", other_zones)
            .await
            .unwrap();
        assert_eq!(handle.inner.lock().unwrap().created, 2);
    }

    #[tokio::test]
    async fn requests_that_cannot_be_met_are_refused_before_any_write() {
        let cases = [
            (
                json!({ "destination_ports": ["443"] }),
                "TCP, UDP or TCP_UDP",
            ),
            (
                json!({ "source_ports": ["443"], "ip_protocol": "ICMP" }),
                "TCP, UDP or TCP_UDP",
            ),
            (
                json!({ "ip_protocol": "ICMP", "ip_version": "IPV4_AND_IPV6" }),
                "ICMP",
            ),
            (
                json!({ "source_ips": ["192.0.2.10/24"] }),
                "the network 192.0.2.0/24",
            ),
            (json!({ "source_ips": ["192.0.2.0/33"] }), "prefix length"),
            (json!({ "source_ips": ["any"] }), "not an IP address"),
            (
                json!({ "source_ips": ["::ffff:192.0.2.1"], "ip_version": "IPV6" }),
                "write it as one",
            ),
            (json!({ "source_ips": [] }), "empty list"),
            (json!({ "destination_network_ids": [] }), "empty list"),
            (
                json!({ "source_ports": [], "ip_protocol": "TCP" }),
                "empty list",
            ),
            (
                json!({ "source_ips": ["2001:db8::1"] }),
                "does not fit ip_version IPV4",
            ),
            (
                json!({ "source_ips": ["192.0.2.1"], "ip_version": "IPV6" }),
                "does not fit",
            ),
            (json!({ "source_network_ids": ["any"] }), "UUID"),
            (json!({ "source_zone_id": "any" }), "UUID"),
            (
                json!({ "source_ips": ["192.0.2.1"], "source_network_ids": [NET] }),
                "cannot both be sent",
            ),
            (
                json!({ "destination_ips": ["192.0.2.1"], "destination_network_ids": [NET] }),
                "cannot both be sent",
            ),
            (
                json!({
                    "source_ips": ["192.0.2.1"],
                    "destination_ips": ["2001:db8::1"],
                    "ip_version": "IPV4_AND_IPV6"
                }),
                "no IP version in common",
            ),
        ];
        for (more, words) in cases {
            let handle = v11();
            let result = call(&handle, "create_firewall_policy", create_with(more.clone())).await;
            let error = result.expect_err(&more.to_string());
            assert!(error.contains(words), "{more}: {error}");
            assert!(handle.writes().is_empty(), "{more}");
        }
    }

    #[tokio::test]
    async fn every_restriction_is_sent_in_the_published_format() {
        let protocols = [
            ("TCP", "IPV4", Some("TCP")),
            ("UDP", "IPV6", Some("UDP")),
            ("ICMP", "IPV4", Some("ICMP")),
            ("ICMP", "IPV6", Some("ICMPV6")),
            ("TCP", "IPV4_AND_IPV6", Some("TCP")),
            ("TCP_UDP", "IPV4", None),
            ("TCP_UDP", "IPV6", None),
            ("TCP_UDP", "IPV4_AND_IPV6", None),
        ];
        let sides = [
            json!({ "source_ips": ["ADDRESS", "ADDRESS"], "destination_network_ids": [NET, NET] }),
            json!({ "source_network_ids": [NET], "destination_ips": ["ADDRESS"] }),
        ];
        for network in ["10.2.105", "11.1.65"] {
            for (protocol, version, name) in protocols {
                let address = if version == "IPV6" {
                    "2001:db8::1"
                } else {
                    "192.0.2.1"
                };
                for side in &sides {
                    let side = side.to_string().replace("ADDRESS", address);
                    let mut args = create_with(serde_json::from_str(&side).unwrap());
                    args["ip_protocol"] = json!(protocol);
                    args["ip_version"] = json!(version);
                    if protocol != "ICMP" {
                        args["source_ports"] = json!([443, "443", "80-81"]);
                        args["destination_ports"] = json!(["8443"]);
                    }
                    // the fake gateway refuses a body that is not in the published format
                    let handle = MockHandle::new(network);
                    let stored = call(&handle, "create_firewall_policy", args).await.unwrap();
                    let filter = &stored["ipProtocolScope"]["protocolFilter"];
                    match name {
                        Some(name) => assert_eq!(filter["protocol"]["name"], name),
                        None => assert_eq!(filter["preset"]["name"], "TCP_UDP"),
                    }
                    // each side has its one address or network, once, and its ports next to it
                    for (side, ports) in [("source", 2), ("destination", 1)] {
                        let filter = &stored[side]["trafficFilter"];
                        let place = &filter["ipAddressFilter"]["items"];
                        let place = place
                            .as_array()
                            .or(filter["networkFilter"]["networkIds"].as_array());
                        assert_eq!(place.map(Vec::len), Some(1), "{side}: {stored}");
                        let expected = if protocol == "ICMP" {
                            None
                        } else {
                            Some(ports)
                        };
                        let ports = filter["portFilter"]["items"].as_array();
                        assert_eq!(ports.map(Vec::len), expected, "{side}: {stored}");
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn the_answer_says_what_a_policy_covers() {
        let states = |action| {
            format!("This {action} policy covers every connection state, so it can also stop replies to connections that the other side opened.")
        };
        let only = |action, version| format!("This {action} policy covers {version} only.");
        let both = "IPV4_AND_IPV6";
        let cases = [
            (
                json!({ "action_type": "BLOCK" }),
                vec![only("BLOCK", "IPv4"), states("BLOCK")],
            ),
            (
                json!({ "action_type": "REJECT", "ip_version": "IPV6" }),
                vec![only("REJECT", "IPv6"), states("REJECT")],
            ),
            (
                json!({ "action_type": "BLOCK", "ip_version": both, "destination_ips": ["192.0.2.0/24"] }),
                vec![only("BLOCK", "IPv4"), states("BLOCK")],
            ),
            (
                json!({ "action_type": "BLOCK", "ip_version": both, "source_ips": ["192.0.2.1", "2001:db8::1"] }),
                vec![states("BLOCK")],
            ),
            (json!({ "action_type": "ALLOW" }), vec![]),
        ];
        for (more, notes) in cases {
            let handle = v11();
            handle.inner.lock().unwrap().policies.clear();
            let stored = call(&handle, "create_firewall_policy", create_with(more.clone()))
                .await
                .unwrap();
            let expected = if notes.is_empty() {
                Value::Null
            } else {
                json!(notes)
            };
            assert_eq!(stored["notes"], expected, "{more}");
        }
        // an update can make a policy block something too
        let args = json!({ "policy_id": "user-1", "action_type": "BLOCK" });
        let stored = call(&v11(), "update_firewall_policy", args).await.unwrap();
        assert_eq!(
            stored["notes"],
            json!([only("BLOCK", "IPv4"), states("BLOCK")])
        );
    }

    #[tokio::test]
    async fn own_policies_are_found_behind_many_others() {
        let handle = v11();
        for i in 0..450 {
            let policy = sample_policy(&format!("a-{i}"), "Other", Some("DERIVED"));
            let mut state = handle.inner.lock().unwrap();
            state.policies.insert(format!("a-{i}"), policy);
        }
        let list = "list_firewall_policies";
        let own = json!({ "user_defined_only": true });
        let answer = call(&handle, list, own).await.unwrap();
        let ids: Vec<&str> = answer["data"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|p| p["id"].as_str())
            .collect();
        assert_eq!(ids, ["user-1", "vpn-1"]);
        assert_eq!(
            (&answer["count"], &answer["totalCount"]),
            (&json!(2), &json!(2))
        );
        let second = json!({ "user_defined_only": true, "offset": 1, "limit": 1 });
        let answer = call(&handle, list, second).await.unwrap();
        assert_eq!(answer["data"][0]["id"], "vpn-1");
        assert_eq!(
            (&answer["count"], &answer["totalCount"]),
            (&json!(1), &json!(2))
        );
    }

    #[tokio::test]
    async fn policies_that_are_checked_first_are_named() {
        let handle = v11();
        for id in ["sys-1", "vpn-1", "derived-1", "no-origin-1"] {
            handle.put_policy(id, |p| p["enabled"] = json!(false));
        }
        let stored = call(&handle, "create_firewall_policy", base_create())
            .await
            .unwrap();
        assert_eq!(
            stored["notes"][0],
            "1 enabled policies for these zones have a lower index and are checked first: ALLOW \"Allow IoT to Printer\"."
        );
    }

    #[tokio::test]
    async fn an_update_changes_only_what_was_asked() {
        let handle = v11();
        handle.put_policy("user-1", |p| {
            p["reportFlowEnabled"] = json!(false);
            p["connectionStateFilter"] = json!(["NEW", "INVALID"]);
            p["ipsecFilter"] = json!("MATCH_ENCRYPTED");
            p["schedule"] = Value::Null;
            p["source"]["trafficFilter"] = json!({
                "type": "NETWORK",
                "networkFilter": { "matchOpposite": true, "networkIds": [NET] }
            });
        });
        let before = handle.policy("user-1");
        let args = json!({ "policy_id": "user-1", "description": "new text" });
        call(&handle, "update_firewall_policy", args).await.unwrap();
        let mut expected = before;
        expected["description"] = json!("new text");
        expected.as_object_mut().unwrap().remove("schedule"); // null and missing are the same
        assert_eq!(handle.policy("user-1"), expected);
    }

    #[tokio::test]
    async fn an_update_reports_what_is_stored() {
        use Fault::{DoneBut, NotDone};
        let cases: [(MockHandle, Option<&str>); 7] = [
            (v11().faults("PUT", &[Some(DoneBut(504))]), None),
            (
                v11().faults("PUT", &[Some(NotDone(200))]),
                Some("policy user-1 was not changed"),
            ),
            (
                v11().faults("PUT", &[Some(NotDone(504))]),
                Some("policy user-1 was not changed"),
            ),
            (
                v11().faults("PUT", &[Some(NotDone(400))]),
                Some("policy user-1 was not changed"),
            ),
            (
                v11().faults("GET", &[None, Some(NotDone(500))]),
                Some("not certain whether policy user-1 was changed"),
            ),
            (
                v11().on_store(|p| p["connectionStateFilter"] = json!(["NEW"])),
                Some("differs from the request: connectionStateFilter: sent nothing"),
            ),
            (
                v11().on_store(|p| p["name"] = json!("Other")),
                Some("It is active."),
            ),
        ];
        for (handle, words) in cases {
            let args = json!({ "policy_id": "user-1", "description": "new text" });
            let result = call(&handle, "update_firewall_policy", args).await;
            match words {
                None => assert_eq!(result.unwrap()["description"], "new text"),
                Some(words) => {
                    let error = result.unwrap_err();
                    assert!(error.contains(words), "{words}: {error}");
                }
            }
        }
    }

    #[tokio::test]
    async fn an_update_without_a_change_is_refused() {
        for more in [
            json!({}),
            json!({ "reason": "lab" }),
            json!({ "enabled": true, "name": "Allow IoT to Printer" }),
            json!({ "enabled": null }),
        ] {
            let handle = v11();
            let mut args = more.clone();
            args["policy_id"] = json!("user-1");
            let result = call(&handle, "update_firewall_policy", args).await;
            assert!(result.unwrap_err().contains("nothing to change"), "{more}");
            assert!(handle.writes().is_empty());
        }
    }

    #[tokio::test]
    async fn return_traffic_is_a_decision_when_a_policy_becomes_allow() {
        let handle = v11();
        handle.put_policy("user-1", |p| p["action"] = json!({ "type": "BLOCK" }));
        let mut args = json!({ "policy_id": "user-1", "action_type": "ALLOW" });
        let result = call(&handle, "update_firewall_policy", args.clone()).await;
        assert!(result
            .unwrap_err()
            .contains("allow_return_traffic is required"));
        assert!(handle.writes().is_empty());
        args["allow_return_traffic"] = json!(false);
        call(&handle, "update_firewall_policy", args).await.unwrap();
        assert_eq!(
            handle.policy("user-1")["action"],
            json!({ "type": "ALLOW", "allowReturnTraffic": false })
        );
    }

    #[tokio::test]
    async fn a_delete_reports_what_is_left() {
        use Fault::{DoneBut, NotDone};
        let cases = [
            (v11().faults("DELETE", &[Some(DoneBut(504))]), None),
            (
                v11().faults("DELETE", &[Some(NotDone(504))]),
                Some("user-1 is still there"),
            ),
            (
                v11().faults("DELETE", &[Some(NotDone(200))]),
                Some("user-1 is still there"),
            ),
            (
                v11().faults("GET", &[None, Some(NotDone(500))]),
                Some("not certain whether policy user-1 was deleted"),
            ),
        ];
        for (handle, words) in cases {
            let result = call(
                &handle,
                "delete_firewall_policy",
                json!({ "policy_id": "user-1" }),
            );
            match (result.await, words) {
                (Ok(answer), None) => assert_eq!(answer["deleted"], true),
                (Err(error), Some(words)) => assert!(error.contains(words), "{error}"),
                (result, _) => panic!("{words:?}, got {result:?}"),
            }
        }
    }

    #[tokio::test]
    async fn every_write_leaves_an_audit_line_with_the_id_also_when_the_call_is_cut_off() {
        let handle = v11()
            .faults("POST", &[Some(Fault::Slow(1000)), None])
            .on_store(|p| {
                if p["name"] == "Differs" {
                    p["connectionStateFilter"] = json!(["NEW"]);
                }
            });
        let (base, _) = spawn_mock_with_handle(handle.clone()).await;
        let path = test_audit_path("firewall-lines");
        let audit = AuditLogger::with_file(SERVICE_NAME, path.clone());
        let client = UniFiClient::new_for_test_with_audit(base, "example-unifi-key", audit);
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, Arc::new(client));
        let create = reg.get("create_firewall_policy").unwrap();
        // the caller leaves as soon as the gateway has the policy, the work goes on
        let sent = async {
            while handle.writes().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::select! {
            _ = create.call(base_create()) => panic!("not cut off"),
            () = sent => {}
        }
        // the next write waits for the first one
        let result = create.call(create_with(json!({ "name": "Differs" }))).await;
        assert!(result.is_err());
        let update = reg.get("update_firewall_policy").unwrap();
        update
            .call(json!({ "policy_id": "user-1", "enabled": false, "reason": "lab" }))
            .await
            .unwrap();
        let events = read_audit_events(&path);
        let lines: Vec<(&str, &str)> = events
            .iter()
            .map(|e| (e["tool"].as_str().unwrap(), e["outcome"].as_str().unwrap()))
            .collect();
        assert_eq!(
            lines,
            [
                ("create_firewall_policy", "ok"),
                ("create_firewall_policy", "error"),
                ("update_firewall_policy", "ok")
            ]
        );
        assert_eq!(events[0]["details"]["policy_id"], "pol-created-1");
        assert_eq!(events[1]["details"]["policy_id"], "pol-created-2");
        assert_eq!(events[2]["target"], "user-1");
        assert_eq!(events[2]["details"]["old"], json!({ "enabled": true }));
        assert_eq!(events[2]["details"]["new"], json!({ "enabled": false }));
        assert_eq!(handle.policy("pol-created-1")["enabled"], true);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn two_updates_at_the_same_time_keep_both_changes() {
        let handle = v11().faults("PUT", &[Some(Fault::Slow(100))]);
        let (base, _) = spawn_mock_with_handle(handle.clone()).await;
        let reg = registry_for(base);
        let update = reg.get("update_firewall_policy").unwrap();
        let (a, b) = tokio::join!(
            update.call(json!({ "policy_id": "user-1", "name": "New name" })),
            update.call(json!({ "policy_id": "user-1", "description": "new text" })),
        );
        assert!(a.is_ok() && b.is_ok());
        let stored = handle.policy("user-1");
        assert_eq!(stored["name"], "New name");
        assert_eq!(stored["description"], "new text");
    }

    #[test]
    fn writes_that_can_cut_access_are_labelled_as_destructive() {
        let reg = registry_for("http://192.0.2.1".to_string());
        for name in [
            "create_firewall_policy",
            "update_firewall_policy",
            "delete_firewall_policy",
            "update_switch_port",
        ] {
            let tool = reg.get(name).unwrap();
            assert!(tool.definition().annotations.destructive_hint, "{name}");
        }
    }

    #[tokio::test]
    async fn an_answer_that_is_no_policy_is_not_a_read_back() {
        let cases = [
            (
                "create_firewall_policy",
                base_create(),
                "could not be read back",
            ),
            (
                "update_firewall_policy",
                json!({ "policy_id": "user-1", "enabled": false }),
                "not certain",
            ),
            (
                "delete_firewall_policy",
                json!({ "policy_id": "user-1" }),
                "not certain",
            ),
        ];
        for (tool, args, words) in cases {
            // the read-back is an empty 200
            let handle = v11().faults("GET", &[None, Some(Fault::NotDone(200))]);
            let (error, outcome) = failed(&handle, tool, args).await;
            assert!(
                error.contains(words) && !error.contains("It is active"),
                "{tool}: {error}"
            );
            assert_eq!(outcome, "unknown", "{tool}");
        }
    }

    #[tokio::test]
    async fn a_write_whose_caller_is_gone_is_never_started() {
        let handle = v11().faults("POST", &[Some(Fault::Slow(300))]);
        let (base, _) = spawn_mock_with_handle(handle.clone()).await;
        let reg = registry_for(base);
        let create = reg.get("create_firewall_policy").unwrap();
        let update = reg.get("update_firewall_policy").unwrap();
        let gone = async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let call = update.call(json!({ "policy_id": "user-1", "enabled": false }));
            assert!(tokio::time::timeout(Duration::from_millis(50), call)
                .await
                .is_err());
        };
        let (created, ()) = tokio::join!(create.call(base_create()), gone);
        created.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(handle.policy("user-1")["enabled"], true);
    }

    #[tokio::test]
    async fn only_a_refusal_is_final() {
        use Fault::NotDone;
        let id = json!({ "policy_id": "user-1" });
        for (code, refused) in [
            (400, true),
            (429, true),
            (200, false),
            (408, false),
            (504, false),
        ] {
            for (method, tool, args) in [
                ("POST", "create_firewall_policy", base_create()),
                ("PUT", "create_firewall_policy", base_create()),
                (
                    "PUT",
                    "update_firewall_policy",
                    json!({ "policy_id": "user-1", "enabled": false }),
                ),
                ("DELETE", "delete_firewall_policy", id.clone()),
            ] {
                let handle = v11().faults(method, &[Some(NotDone(code))]);
                let (error, outcome) = failed(&handle, tool, args).await;
                assert_eq!(
                    error.contains("can still arrive"),
                    !refused,
                    "{tool} {code}: {error}"
                );
                let expected = if refused { "error" } else { "unknown" };
                assert_eq!(outcome, expected, "{tool} {code}");
            }
        }
    }

    #[tokio::test]
    async fn a_repeated_create_says_whether_the_policy_is_on() {
        let handle = v11().faults("GET", &[None, Some(Fault::NotDone(500))]);
        call(&handle, "create_firewall_policy", base_create())
            .await
            .unwrap_err();
        let error = call(&handle, "create_firewall_policy", base_create())
            .await
            .unwrap_err();
        assert!(
            error.contains("enabled: sent true, stored false"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_field_inside_an_item_counts_too() {
        let handle = v11().on_store(|p| {
            p["destination"]["trafficFilter"]["ipAddressFilter"]["items"][0]["somethingNew"] =
                json!(1);
        });
        let args = create_with(json!({ "destination_ips": ["192.0.2.7"] }));
        assert!(call(&handle, "create_firewall_policy", args).await.is_err());
        assert_eq!(handle.policy("pol-created-1")["enabled"], false);
    }

    #[tokio::test]
    async fn a_page_that_is_empty_too_early_is_no_end() {
        let app = Router::new().fallback(any(|uri: Uri| async move {
            let row = |i| sample_policy(&format!("a-{i}"), "Other", Some("USER_DEFINED"));
            let first = uri.query().unwrap_or("").contains("offset=0");
            let data: Vec<Value> = (0..200).filter(|_| first).map(row).collect();
            Json(json!({ "data": data, "totalCount": 201 }))
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let list = registry_for(base).get("list_firewall_policies").unwrap();
        let answer = list.call(json!({ "user_defined_only": true })).await;
        assert!(answer.unwrap_err().to_string().contains("incomplete"));
    }

    #[tokio::test]
    async fn a_404_after_a_failed_delete_is_checked_in_the_list() {
        use Fault::NotDone;
        let handle = v11()
            .faults("DELETE", &[Some(NotDone(404))])
            .faults("GET", &[None, Some(NotDone(404))]);
        let result = call(
            &handle,
            "delete_firewall_policy",
            json!({ "policy_id": "user-1" }),
        )
        .await;
        assert!(
            result.is_err(),
            "{result:?}, but the policy is still there: {}",
            handle.policy("user-1")["name"]
        );
    }

    #[tokio::test]
    async fn a_policy_that_differs_once_it_is_on_is_switched_off_again() {
        let create = "create_firewall_policy";
        let handle = v11().on_store(|p| {
            if p["enabled"] == true {
                p["connectionStateFilter"] = json!(["NEW"]);
            }
        });
        let (_, outcome) = failed(&handle, create, base_create()).await;
        assert_eq!(handle.policy("pol-created-1")["enabled"], false);
        assert_eq!(outcome, "error");

        let another = create_with(json!({ "name": "Another policy" }));
        let handle = handle.faults("PUT", &[None, Some(Fault::NotDone(500))]);
        let (error, outcome) = failed(&handle, create, another).await;
        assert!(error.contains("may be active"));
        assert_eq!(outcome, "unknown");
    }

    #[test]
    fn an_action_that_stays_the_same_keeps_its_fields() {
        let mut body = json!({ "action": { "type": "BLOCK", "somethingNew": 1 } });
        unifi_mcp::firewall::apply_update_fields(&mut body, &json!({ "action_type": "BLOCK" }))
            .unwrap();
        assert_eq!(body["action"]["somethingNew"], 1);
    }

    #[tokio::test]
    async fn nothing_is_created_without_a_complete_list() {
        // unreadable, and readable without totalCount (an empty 200)
        for code in [500, 200] {
            let handle = v11().faults("GET", &[Some(Fault::NotDone(code))]);
            let result = call(&handle, "create_firewall_policy", base_create()).await;
            assert!(result.is_err() && handle.writes().is_empty(), "{code}");
        }
        let upper = v11();
        upper.put_policy("user-1", |p| {
            p["source"]["zoneId"] = json!(ZONE_A.to_uppercase())
        });
        let twin = create_with(json!({ "name": "Allow IoT to Printer" }));
        assert!(call(&upper, "create_firewall_policy", twin).await.is_err());
    }

    #[tokio::test]
    async fn the_audit_lines_say_what_happened() {
        let handle = v11().faults("DELETE", &[Some(Fault::NotDone(504))]);
        let (base, _) = spawn_mock_with_handle(handle.clone()).await;
        let path = test_audit_path("firewall-content");
        let audit = AuditLogger::with_file(SERVICE_NAME, path.clone());
        let client = UniFiClient::new_for_test_with_audit(base, "example-unifi-key", audit);
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, Arc::new(client));
        let create = reg.get("create_firewall_policy").unwrap();
        let delete = reg.get("delete_firewall_policy").unwrap();
        create.call(base_create()).await.unwrap();
        for id in ["user-1", "sys-1"] {
            delete.call(json!({ "policy_id": id })).await.unwrap_err();
        }
        let events = read_audit_events(&path);
        assert_eq!(events.len(), 3);
        assert_eq!(events[0]["details"]["new"]["name"], "Allow lab to gateway");
        assert_eq!(events[1]["details"]["old"]["name"], "Allow IoT to Printer");
        let error = events[1]["details"]["error"].as_str().unwrap_or("");
        assert!(error.contains("still there"), "{error}");
        assert_eq!(events[2]["outcome"], "blocked");
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn every_part_of_an_answer_is_checked() {
        let good = json!({ "applicationVersion": "11.1.65", "data": [] });
        let parts = [
            ("list_sites", "/info"),
            ("list_sites", "/sites"),
            ("list_vpn_and_wans", "/wans"),
            ("list_vpn_and_wans", "/servers"),
            ("list_vpn_and_wans", "/site-to-site-tunnels"),
            ("list_port_profiles", "/portconf"),
            ("list_port_profiles", "/networkconf"),
        ];
        assert_every_part_is_checked(registry_for, good, &parts).await;
    }

    #[tokio::test]
    async fn a_broken_answer_is_an_error_and_no_write_follows() {
        let upstream = BrokenUpstream::spawn().await;
        let client = Arc::new(UniFiClient::new_for_test_with_cloud(upstream.base.clone()));
        assert_health(&*client, &upstream, &[""]).await;
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        let policy = json!({
            "name": "Lab", "action_type": "ALLOW", "source_zone_id": ZONE_A, "destination_zone_id": ZONE_B
        });
        let address = json!({ "mac_address": "aa:bb:cc:dd:ee:ff", "fixed_ip": "192.0.2.50" });
        let args = [
            ("create_firewall_policy", policy),
            ("set_client_fixed_ip", address),
        ];
        assert_broken_answers(&reg, &upstream, &args).await;
    }
}
