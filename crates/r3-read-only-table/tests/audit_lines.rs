//! R4: every write tool stores an `intent` line before the upstream call and a `result` line
//! after it, with the value from before the change. One table for the servers that speak HTTP.
//! proton-mcp speaks IMAP and has the same test in its own crate.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use mcp_core::audit::AuditLogger;
use mcp_core::protocol::{JsonRpcRequest, ToolRegistry};
use mcp_core::server::{build_router, HealthProbe, ServerConfig};
use mcp_core::test_support::{plant_markers, R5_SECRET_MARKER};
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

/// Stands in the upstreams and in the arguments wherever something must not reach the log.
const HIDDEN: &str = "example-hidden";

/// Server, tool, arguments, the value from before, and what the log has to say about the new one.
/// "args" means the arguments themselves.
const TABLE: &str = r#"[
["adguard-mcp", "add_rewrite", {"domain": "NAS.example.com", "answer": "192.0.2.7"},
    [{"domain": "nas.example.com", "answer": "192.0.2.6", "enabled": true},
     {"domain": "nas.example.com", "answer": "192.0.2.5", "enabled": true}], "args"],
["adguard-mcp", "add_rewrite", {"domain": "new.example.com", "answer": "192.0.2.7"}, null, "args"],
["adguard-mcp", "delete_rewrite", {"domain": "nas.example.com", "answer": "192.0.2.5"},
    {"domain": "nas.example.com", "answer": "192.0.2.5", "enabled": true}, null],
["adguard-mcp", "toggle_protection", {"enabled": false}, {"enabled": true, "duration": 0}, "args"],
["adguard-mcp", "toggle_filtering", {"enabled": false, "interval_hours": 24},
    {"enabled": true, "interval": 72}, {"enabled": false, "interval": 24}],
["adguard-mcp", "add_custom_rule", {"rule": "||ads.example.com^"},
    {"already_present": false, "total_rules": 2}, {"rule": "||ads.example.com^", "total_rules": 3}],

["evcc-mcp", "set_loadpoint_mode", {"loadpoint_id": 2, "mode": "pv"}, "now", "args"],
["evcc-mcp", "set_loadpoint_limit_soc", {"loadpoint_id": 2, "soc": 80}, 100, "args"],
["evcc-mcp", "set_loadpoint_limit_energy", {"loadpoint_id": 2, "energy_kwh": 10.5}, 7, "args"],
["evcc-mcp", "set_loadpoint_min_current", {"loadpoint_id": 2, "current_a": 7.5}, 6, "args"],
["evcc-mcp", "set_loadpoint_max_current", {"loadpoint_id": 2, "current_a": 15.5}, 16, "args"],
["evcc-mcp", "set_loadpoint_phases", {"loadpoint_id": 2, "phases": 3}, 1, "args"],
["evcc-mcp", "set_loadpoint_vehicle", {"loadpoint_id": 2, "vehicle_name": "car1"}, "car2", "args"],
["evcc-mcp", "set_loadpoint_vehicle", {"loadpoint_id": 2, "vehicle_name": null}, "car2", null],
["evcc-mcp", "set_vehicle_plan",
    {"vehicle_name": "car1", "target_soc": 80, "target_time": "2030-01-01T07:00:00Z"},
    {"soc": 60, "time": "2030-01-01T06:00:00Z"}, "args"],
["evcc-mcp", "delete_vehicle_plan", {"vehicle_name": "car1"}, {"soc": 60, "time": "2030-01-01T06:00:00Z"}, null],
["evcc-mcp", "delete_vehicle_plan", {"vehicle_name": "car2"}, null, null],
["evcc-mcp", "set_vehicle_repeating_plans",
    {"vehicle_name": "car1", "plans": [{"weekdays": [1], "time": "07:30", "tz": "UTC", "soc": 80, "active": true}]},
    [{"soc": 50}], "args"],
["evcc-mcp", "set_battery_priority_soc", {"soc": 50}, 20, "args"],
["evcc-mcp", "set_battery_buffer_soc", {"soc": 50}, 30, "args"],
["evcc-mcp", "set_battery_grid_charge_limit", {"cost": 0.25}, null, "args"],
["evcc-mcp", "set_battery_discharge_control", {"enable": true}, false, "args"],

["hetzner-mcp", "power_action_server", {"server_id": 101, "action": "reboot"}, {"status": "running"}, {"action": "reboot"}],
["hetzner-mcp", "delete_server", {"server_id": 101, "confirm_server_name": "edge-01"}, {"id": 101, "name": "edge-01"}, null],
["hetzner-mcp", "change_server_type",
    {"server_id": 101, "server_type": "cx22", "upgrade_disk": false, "confirm_server_name": "edge-01"},
    {"server_type": "cx11"}, {"server_type": "cx22", "upgrade_disk": false}],
["hetzner-mcp", "create_server_snapshot", {"server_id": 101, "description": "lab"}, null, {"description": "lab"}],
["hetzner-mcp", "change_server_protection", {"server_id": 101, "delete": true, "rebuild": true},
    {"delete": false, "rebuild": false}, {"delete": true, "rebuild": true}],

["home-assistant-mcp", "call_service",
    {"domain": "light", "service": "turn_on", "entity_id": "light.kitchen", "service_data": {"brightness_pct": 40}},
    [{"entity_id": "light.kitchen", "state": "on", "attributes": {"brightness": 120}}],
    {"service": "turn_on", "service_data": {"brightness_pct": 40, "entity_id": "light.kitchen"}}],
["home-assistant-mcp", "call_service",
    {"domain": "light", "service": "turn_off", "service_data": {"entity_id": ["light.missing", "light.kitchen"]}},
    [{"entity_id": "light.kitchen", "state": "on", "attributes": {"brightness": 120}},
     {"entity_id": "light.missing", "state": "unknown", "attributes": {}}], {"service": "turn_off"}],
["home-assistant-mcp", "call_service",
    {"domain": "light", "service": "turn_off", "entity_id": "light.kitchen", "service_data": {"area_id": "hall"}},
    [{"entity_id": "light.kitchen", "state": "unknown", "attributes": {}}], {"service_data": {"area_id": "hall", "entity_id": "light.kitchen"}}],
["home-assistant-mcp", "call_service",
    {"domain": "scene", "service": "turn_on", "entity_id": "scene.evening", "confirm_sensitive": true},
    [{"entity_id": "scene.evening", "state": "unknown", "attributes": {}}], {"service": "turn_on"}],
["home-assistant-mcp", "call_service", {"domain": "light", "service": "turn_off", "service_data": {"area_id": "hall"}},
    "unknown", {"service_data": {"area_id": "hall"}}],
["home-assistant-mcp", "call_service",
    {"domain": "switch", "service": "turn_off", "entity_id": "switch.gpio_pin_4"},
    [{"entity_id": "switch.gpio_pin_4", "state": "on", "attributes": {}}], {"service": "turn_off"}],
["home-assistant-mcp", "call_service",
    {"domain": "media_player", "service": "volume_set", "entity_id": "media_player.kitchen", "service_data": {"volume_level": 0.2}},
    [{"entity_id": "media_player.kitchen", "state": "playing", "attributes": {"source": "HDMI 1", "volume_level": 0.4}}],
    {"service_data": {"volume_level": 0.2, "entity_id": "media_player.kitchen"}}],
["home-assistant-mcp", "set_input_helper", {"entity_id": "input_number.target", "value": 21.5},
    [{"entity_id": "input_number.target", "state": "19.0", "attributes": {}}], "args"],
["home-assistant-mcp", "set_input_helper", {"entity_id": "input_text.shopping_list", "value": "Bread"},
    [{"entity_id": "input_text.shopping_list", "state": "Milk", "attributes": {"mode": "text"}}], "args"],
["home-assistant-mcp", "set_input_helper", {"entity_id": "input_text.front_door_code", "value": "example-hidden-2"},
    [{"entity_id": "input_text.front_door_code", "state": "[REDACTED]", "attributes": {"mode": "text"}}], {"value": "[REDACTED]"}],
["home-assistant-mcp", "set_input_helper", {"entity_id": "input_text.weather_api_key", "value": "example-hidden-2"},
    [{"entity_id": "input_text.weather_api_key", "state": "[REDACTED]", "attributes": {"mode": "text"}}], {"value": "[REDACTED]"}],
["home-assistant-mcp", "set_input_helper", {"entity_id": "input_text.guest_wifi", "value": "example-hidden-2"},
    [{"entity_id": "input_text.guest_wifi", "state": "[REDACTED]", "attributes": {"mode": "text"}}], {"value": "[REDACTED]"}],
["home-assistant-mcp", "call_service",
    {"domain": "input_text", "service": "set_value", "service_data": {"entity_id": ["input_text.guest", "input_text.missing"], "value": "example-hidden-2"}},
    [{"entity_id": "input_text.guest", "state": "[REDACTED]", "attributes": {"mode": "password"}},
     {"entity_id": "input_text.missing", "state": "unknown", "attributes": {}}], {"service_data": {"value": "[REDACTED]"}}],
["home-assistant-mcp", "call_service",
    {"domain": "input_number", "service": "set_value", "service_data": {"entity_id": "input_number.door_pin", "area_id": "hall", "value": "example-hidden-2"}},
    [{"entity_id": "input_number.door_pin", "state": "unknown", "attributes": {}}], {"service_data": {"value": "[REDACTED]"}}],
["home-assistant-mcp", "call_service",
    {"domain": "input_text", "service": "set_value", "service_data": {"label_id": "doors", "value": "example-hidden-2"}},
    "unknown", {"service_data": {"label_id": "doors", "value": "[REDACTED]"}}],
["home-assistant-mcp", "call_service",
    {"domain": "input_select", "service": "select_option", "entity_id": "input_select.door_code", "service_data": {"option": "example-hidden-2"}},
    [{"entity_id": "input_select.door_code", "state": "[REDACTED]", "attributes": {}}], {"service_data": {"option": "[REDACTED]"}}],
["home-assistant-mcp", "call_service",
    {"domain": "input_select", "service": "set_options", "entity_id": "input_select.door_code", "service_data": {"options": ["example-hidden-2"]}},
    [{"entity_id": "input_select.door_code", "state": "[REDACTED]", "attributes": {}}], {"service_data": {"options": "[REDACTED]"}}],
["home-assistant-mcp", "trigger_automation", {"entity_id": "automation.lights", "skip_condition": false}, null, "args"],
["home-assistant-mcp", "run_script", {"entity_id": "script.evening", "variables": {"level": 3}}, null, "args"],

["immich-mcp", "create_album", {"album_name": "Summer"}, null, {"albumName": "Summer"}],
["immich-mcp", "add_assets_to_album",
    {"album_id": "22222222-2222-4222-8222-222222222222", "asset_ids": ["11111111-1111-4111-8111-111111111111"]},
    "unknown", {"ids": ["11111111-1111-4111-8111-111111111111"]}],

["nextcloud-mcp", "create_folder", {"path": "/Projects/2026"}, null, "args"],
["nextcloud-mcp", "create_share",
    {"path": "/Projects", "share_type": 3, "permissions": 1, "expire_date": "2030-01-01", "note": "example-hidden"},
    null, {"path": "/Projects", "permissions": "1", "expireDate": "2030-01-01", "note": {"bytes": 14}}],
["nextcloud-mcp", "delete_share", {"share_id": 17},
    {"path": "/Projects", "share_type": 3, "share_with": null, "permissions": 1, "expiration": null}, null],
["nextcloud-mcp", "delete_share", {"share_id": 18},
    {"path": "/Projects", "share_type": 0, "share_with": "bob", "permissions": 31, "expiration": null}, null],
["nextcloud-mcp", "move_path", {"source_path": "/a.txt", "destination_path": "/b.txt"},
    {"path": "/a.txt"}, {"path": "/b.txt", "overwrite": false}],

["paperless-mcp", "update_document_metadata", {"document_id": 7, "title": "New title", "correspondent_id": 4},
    {"title": "Old title", "correspondent": 3}, {"title": "New title", "correspondent": 4}],
["paperless-mcp", "assign_document_tags", {"document_id": 7, "tag_ids": [5]}, {"tags": [1, 2]}, {"tags": [1, 2, 5]}],
["paperless-mcp", "assign_document_tags", {"document_id": 7, "tag_ids": [5], "mode": "set"}, {"tags": [1, 2]}, {"tags": [5]}],
["paperless-mcp", "create_tag", {"name": "receipts"}, null, "args"],

["proxmox-mcp", "proxmox_vm_power", {"node": "pve01", "vmid": 100, "action": "reboot"}, {"status": "running"}, "args"],
["proxmox-mcp", "proxmox_container_power", {"node": "pve01", "vmid": 101, "action": "start"}, {"status": "stopped"}, "args"],
["proxmox-mcp", "proxmox_create_snapshot",
    {"node": "pve01", "guest_type": "qemu", "vmid": 100, "snapname": "next", "description": "lab"}, null, "args"],
["proxmox-mcp", "proxmox_rollback_snapshot",
    {"node": "pve01", "guest_type": "qemu", "vmid": 100, "snapname": "before", "confirm": true}, {"status": "running"}, "args"],
["proxmox-mcp", "proxmox_delete_snapshot",
    {"node": "pve01", "guest_type": "qemu", "vmid": 100, "snapname": "before", "confirm": true},
    {"name": "before", "snaptime": 1700000000, "description": {"bytes": 14}}, null],

["unifi-mcp", "create_firewall_policy",
    {"name": "Allow lab", "action_type": "ALLOW", "source_zone_id": "aaaaaaaa-0000-4000-8000-000000000001", "destination_zone_id": "bbbbbbbb-0000-4000-8000-000000000002"},
    null, {"name": "Allow lab", "enabled": true}],
["unifi-mcp", "update_firewall_policy", {"policy_id": "user-1", "enabled": false}, {"enabled": true}, {"enabled": false}],
["unifi-mcp", "delete_firewall_policy", {"policy_id": "user-1"},
    {"id": "user-1", "index": 1, "metadata": {"origin": "USER_DEFINED"}, "name": "Printer", "enabled": true, "description": {"bytes": 14},
     "loggingEnabled": true, "action": {"type": "BLOCK"}, "source": {"zoneId": "aaaaaaaa-0000-4000-8000-000000000001"},
     "destination": {"zoneId": "bbbbbbbb-0000-4000-8000-000000000002"}, "ipProtocolScope": {"ipVersion": "IPV4"}}, null],
["unifi-mcp", "update_switch_port", {"device_name_or_mac": "example-switch", "port_idx": 2, "native_network_id": "net-new"},
    {"port_idx": 2, "native_networkconf_id": "net-old", "poe_mode": "auto"},
    {"port_idx": 2, "native_networkconf_id": "net-new", "poe_mode": "auto"}],
["unifi-mcp", "update_switch_port", {"device_name_or_mac": "example-switch", "port_idx": 3, "poe_mode": "off"},
    null, {"port_idx": 3, "poe_mode": "off"}],
["unifi-mcp", "set_client_fixed_ip", {"mac_address": "aa:bb:cc:dd:ee:ff", "fixed_ip": "192.0.2.50"},
    {"use_fixedip": true, "fixed_ip": "192.0.2.10", "network_id": "net-old", "name": "lab-host",
     "local_dns_record": "lab.example.com", "local_dns_record_enabled": true},
    {"use_fixedip": true, "fixed_ip": "192.0.2.50"}]
]"#;

/// What the upstreams have stored, by path.
const STORED: &str = r#"{
"/control/status": {"protection_enabled": true, "protection_disabled_duration": 0},
"/control/filtering/status": {"enabled": true, "interval": 72, "user_rules": ["||a.example.com^", "||example-hidden^"]},
"/control/rewrite/list": [
    {"domain": "nas.example.com", "answer": "192.0.2.6", "enabled": true},
    {"domain": "nas.example.com", "answer": "192.0.2.5", "enabled": true}],
"/api/state": {
    "prioritySoc": 20, "bufferSoc": 30, "batteryDischargeControl": false,
    "loadpoints": [{"mode": "off"}, {"mode": "now", "limitSoc": 100, "limitEnergy": 7, "minCurrent": 6,
        "maxCurrent": 16, "phasesConfigured": 1, "vehicleName": "car2"}],
    "vehicles": {"car1": {"plan": {"soc": 60, "time": "2030-01-01T06:00:00Z"}, "repeatingPlans": [{"soc": 50}]},
        "car2": {"repeatingPlans": []}}},
"/servers/101": {"server": {"id": 101, "name": "edge-01", "status": "running", "server_type": {"name": "cx11"},
    "protection": {"delete": false, "rebuild": false}}},
"/api/states/light.kitchen": {"state": "on", "attributes":
    {"brightness": 120, "effect_list": ["rainbow"], "entity_picture": "/a?token=example-hidden"}},
"/api/states/scene.evening": {"state": "2026-12-01T10:00:00+00:00", "attributes": {}},
"/api/states/switch.gpio_pin_4": {"state": "on", "attributes": {}},
"/api/states/media_player.kitchen": {"state": "playing", "attributes": {"volume_level": 0.4, "source": "HDMI 1",
    "media_content_id": "http://192.0.2.5/example-hidden/a.m3u8", "media_title": "http://192.0.2.5/a?s=example-hidden"}},
"/api/states/input_number.target": {"state": "19.0", "attributes": {}},
"/api/states/input_number.door_pin": {"state": "example-hidden", "attributes": {}},
"/api/states/input_select.door_code": {"state": "example-hidden", "attributes": {"options": ["example-hidden"]}},
"/api/states/input_text.shopping_list": {"state": "Milk", "attributes": {"mode": "text", "friendly_name": "Shopping"}},
"/api/states/input_text.front_door_code": {"state": "example-hidden", "attributes": {"mode": "text"}},
"/api/states/input_text.weather_api_key": {"state": "example-hidden", "attributes": {"mode": "text"}},
"/api/states/input_text.guest_wifi": {"state": "example-hidden", "attributes": {"mode": "text", "friendly_name": "WiFi password"}},
"/api/states/input_text.guest": {"state": "example-hidden", "attributes": {"mode": "password"}},
"/ocs/v2.php/apps/files_sharing/api/v1/shares/17": {"ocs": {"data": [{"path": "/Projects", "share_type": 3,
    "permissions": 1, "expiration": null, "url": "https://cloud.example.com/s/example-hidden", "share_with": "example-hidden"}]}},
"/ocs/v2.php/apps/files_sharing/api/v1/shares/18": {"ocs": {"data": [{"path": "/Projects", "share_type": 0,
    "permissions": 31, "expiration": null, "share_with": "bob"}]}},
"/api/documents/7/": {"title": "Old title", "correspondent": 3, "tags": [1, 2]},
"/api2/json/nodes/pve01/qemu/100/status/current": {"data": {"status": "running"}},
"/api2/json/nodes/pve01/lxc/101/status/current": {"data": {"status": "stopped"}},
"/api2/json/nodes/pve01/qemu/100/snapshot": {"data": [{"name": "current"},
    {"name": "before", "snaptime": 1700000000, "description": "example-hidden"}]},
"/proxy/network/integration/v1/info": {"applicationVersion": "11.1.65"},
"/proxy/network/api/s/default/stat/device": {"data": [{"_id": "dev-1", "name": "example-switch",
    "port_table": [{"port_idx": 2, "mac_table": [{"hostname": "example-hidden"}]}, {"port_idx": 3}],
    "port_overrides": [{"port_idx": 1}, {"port_idx": 2, "native_networkconf_id": "net-old", "poe_mode": "auto"}]}]},
"/proxy/network/api/s/default/rest/user": {"data": [{"_id": "usr-1", "mac": "aa:bb:cc:dd:ee:ff", "name": "lab-host",
    "use_fixedip": true, "fixed_ip": "192.0.2.10", "network_id": "net-old",
    "local_dns_record": "lab.example.com", "local_dns_record_enabled": true}]}
}"#;

#[derive(Clone)]
struct Row {
    server: String,
    tool: String,
    args: Value,
    old: Value,
    new: Value,
}

fn table() -> Vec<Row> {
    let table: Vec<(String, String, Value, Value, Value)> = serde_json::from_str(TABLE).unwrap();
    let rows = table.into_iter().map(|(server, tool, args, old, new)| Row {
        new: if new == "args" { args.clone() } else { new },
        server,
        tool,
        args,
        old,
    });
    rows.collect()
}

impl Row {
    /// These tools need an answer before they know what to write. Without one they send nothing.
    fn reads_first(&self) -> bool {
        let tools = "change_server_protection change_server_type delete_server add_custom_rule";
        let adds_tags = self.tool == "assign_document_tags" && self.args.get("mode").is_none();
        self.server == "unifi-mcp" || adds_tags || tools.split(' ').any(|tool| tool == self.tool)
    }

    /// A firewall write goes on when its caller is gone.
    fn runs_to_the_end(&self) -> bool {
        self.tool.ends_with("_firewall_policy")
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mood {
    Normal,
    /// A write gets HTTP 400.
    Refuses,
    /// A write gets HTTP 200 with a no inside.
    RefusesInside,
    /// A write is done and gets HTTP 500.
    Fails,
    /// A write is done and gets HTTP 200 with half an answer.
    Half,
    /// A write is done, after that nothing can be read.
    NoReadBack,
    /// The answer to a write takes this many milliseconds.
    Slow(u64),
    /// A read gets an answer that nobody understands.
    Strange,
    /// Every object in an answer has secrets next to its other fields.
    Marked,
}

/// One upstream for all servers. It reads the audit file whenever a write arrives.
#[derive(Clone)]
struct Upstream {
    mood: Mood,
    audit_file: PathBuf,
    /// The audit lines at the moment of each write.
    writes: Arc<Mutex<Vec<Vec<Value>>>>,
    /// How many of them there are at the moment of each read.
    reads: Arc<Mutex<Vec<usize>>>,
    policies: Arc<Mutex<BTreeMap<String, Value>>>,
}

impl Upstream {
    async fn start(mood: Mood, audit_file: &Path) -> (Self, String) {
        let rows = table().into_iter();
        let mut policies = rows.filter(|row| row.tool == "delete_firewall_policy");
        let mut policy = policies.next().unwrap().old;
        policy["description"] = json!(HIDDEN);
        let upstream = Self {
            mood,
            audit_file: audit_file.to_path_buf(),
            writes: Arc::default(),
            reads: Arc::default(),
            policies: Arc::new(Mutex::new([("user-1".to_string(), policy)].into())),
        };
        let app = Router::new().fallback(answer).with_state(upstream.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (upstream, base)
    }

    fn writes(&self) -> Vec<Vec<Value>> {
        self.writes.lock().unwrap().clone()
    }

    fn reads(&self) -> Vec<usize> {
        self.reads.lock().unwrap().clone()
    }

    fn policy(&self, method: &Method, id: &str, body: &[u8]) -> Option<Value> {
        let mut policies = self.policies.lock().unwrap();
        match (method.as_str(), id) {
            ("GET", "") => {
                let all: Vec<&Value> = policies.values().collect();
                Some(json!({ "data": all, "totalCount": all.len() }))
            }
            ("GET", id) => policies.get(id).cloned(),
            ("DELETE", id) => policies.remove(id),
            (_, id) => {
                let id = if id.is_empty() { "user-2" } else { id };
                let mut policy: Value = serde_json::from_slice(body).unwrap();
                policy["id"] = json!(id);
                policies.insert(id.to_string(), policy.clone());
                Some(policy)
            }
        }
    }
}

async fn answer(State(up): State<Upstream>, method: Method, uri: Uri, body: Bytes) -> Response {
    let path = uri.path();
    if method != Method::GET {
        let lines = lines(&up.audit_file);
        up.writes.lock().unwrap().push(lines);
        match up.mood {
            Mood::Refuses => return (StatusCode::BAD_REQUEST, "refused").into_response(),
            Mood::RefusesInside if path.starts_with("/api/services/") => {
                return Json(json!([])).into_response()
            }
            Mood::RefusesInside if !path.ends_with("/assets") => {
                return Json(json!({ "meta": { "rc": "error", "msg": "refused" } })).into_response()
            }
            Mood::Slow(millis) => tokio::time::sleep(Duration::from_millis(millis)).await,
            _ => {}
        }
    } else {
        up.reads.lock().unwrap().push(lines(&up.audit_file).len());
        if up.mood == Mood::Strange {
            return Json(json!({ "strange": true })).into_response();
        }
        if up.mood == Mood::NoReadBack && !up.writes().is_empty() {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    }
    let mut found = if let Some((_, id)) = path.split_once("/firewall/policies") {
        up.policy(&method, id.trim_start_matches('/'), &body)
    } else if path.ends_with("/assets") {
        // A photo that was in the album before is fine.
        let refused = up.mood == Mood::RefusesInside;
        let error = if refused { "refused" } else { "duplicate" };
        Some(json!([{ "id": "example", "success": false, "error": error }]))
    } else if method == Method::GET {
        let stored: Value = serde_json::from_str(STORED).unwrap();
        stored.get(path).cloned()
    } else if path.starts_with("/api/services/") {
        let changed = json!({ "entity_id": "light.kitchen", "state": "example" });
        Some(json!([changed, changed]))
    } else {
        Some(json!({ "data": "example" }))
    };
    match up.mood {
        Mood::Fails if method != Method::GET => {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
        Mood::Half if method != Method::GET => return "{\"data\": \"exam".into_response(),
        // The firewall tools compare all fields with the request, one more is an error there.
        Mood::Marked if !path.contains("/firewall/") => {
            found.iter_mut().for_each(|v| plant_markers(v, true, &[]))
        }
        _ => {}
    }
    let missing = || StatusCode::NOT_FOUND.into_response();
    found.map_or_else(missing, |found| Json(found).into_response())
}

fn lines(audit_file: &Path) -> Vec<Value> {
    let text = std::fs::read_to_string(audit_file).unwrap_or_default();
    let lines = text.lines().map(|line| serde_json::from_str(line).unwrap());
    lines.collect()
}

fn new_audit_file() -> PathBuf {
    static FILES: AtomicUsize = AtomicUsize::new(0);
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-audit");
    std::fs::create_dir_all(&dir).unwrap();
    let number = FILES.fetch_add(1, Ordering::Relaxed);
    let file = dir.join(format!("r4-{}-{number}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&file);
    file
}

/// The tools of a server, as its program registers them with writes on.
fn registry(server: &str, base: &str, audit_file: &Path) -> ToolRegistry {
    static ENV: Mutex<()> = Mutex::new(());
    let _turn = ENV.lock().unwrap_or_else(|e| e.into_inner());
    for (name, value) in [
        ("MCP_READ_ONLY", "false"),
        ("ADGUARD_BASE_URL", base),
        ("ADGUARD_USERNAME", "example-user"),
        ("ADGUARD_PASSWORD", "example-password"),
        ("EVCC_BASE_URL", base),
        ("HETZNER_API_BASE", base),
        ("HETZNER_API_TOKEN", "example-token"),
        ("HOME_ASSISTANT_URL", base),
        ("HOME_ASSISTANT_TOKEN", "example-token"),
        (
            "HOME_ASSISTANT_ALLOWED_ACTIONS",
            "script.evening,automation.lights",
        ),
        ("IMMICH_BASE_URL", base),
        ("IMMICH_API_KEY", "example-key"),
        ("NEXTCLOUD_BASE_URL", base),
        ("NEXTCLOUD_USERNAME", "alice"),
        ("NEXTCLOUD_APP_PASSWORD", "example-password"),
        ("PAPERLESS_BASE_URL", base),
        ("PAPERLESS_API_TOKEN", "example-token"),
        ("PROXMOX_BASE_URL", base),
        ("PROXMOX_API_TOKEN_ID", "mcp@pve!monitor"),
        (
            "PROXMOX_API_TOKEN_SECRET",
            "00000000-0000-0000-0000-000000000000",
        ),
        ("UNIFI_LOCAL_BASE_URL", base),
        ("UNIFI_LOCAL_API_KEY", "example-key"),
        ("UNIFI_DEFAULT_SITE_ID", "site-1"),
    ] {
        std::env::set_var(name, value);
    }
    std::env::set_var("MCP_AUDIT_LOG_FILE", audit_file);

    let mut reg = ToolRegistry::new();
    match server {
        "adguard-mcp" => {
            let client = adguard_mcp::client::AdGuardClient::from_env().unwrap();
            adguard_mcp::tools::register_all(&mut reg, Arc::new(client));
        }
        "evcc-mcp" => {
            let config = evcc_mcp::config::EvccConfig::from_env().unwrap();
            let client = evcc_mcp::client::EvccClient::new(config).unwrap();
            evcc_mcp::tools::register_tools(&mut reg, client, AuditLogger::new(server));
        }
        "hetzner-mcp" => {
            let client = hetzner_mcp::client::HetznerClient::from_env().unwrap();
            hetzner_mcp::tools::register_all(&mut reg, Arc::new(client));
        }
        "home-assistant-mcp" => {
            let config = home_assistant_mcp::config::HomeAssistantConfig::from_env().unwrap();
            let client = home_assistant_mcp::client::HomeAssistantClient::new(config).unwrap();
            home_assistant_mcp::tools::register_tools(&mut reg, client, AuditLogger::new(server));
        }
        "immich-mcp" => {
            let client = immich_mcp::client::ImmichClient::from_env().unwrap();
            immich_mcp::tools::register_all(&mut reg, Arc::new(client));
        }
        "nextcloud-mcp" => {
            let client = nextcloud_mcp::client::NextcloudClient::from_env().unwrap();
            nextcloud_mcp::tools::register_all(&mut reg, Arc::new(client));
        }
        "paperless-mcp" => {
            let client = paperless_mcp::client::PaperlessClient::from_env().unwrap();
            paperless_mcp::tools::register_all(&mut reg, Arc::new(client));
        }
        "proxmox-mcp" => {
            let client = proxmox_mcp::client::ProxmoxClient::from_env().unwrap();
            proxmox_mcp::tools::register_all(&mut reg, Arc::new(client));
        }
        "unifi-mcp" => {
            let client = unifi_mcp::client::UniFiClient::from_env().unwrap();
            unifi_mcp::tools::register_all(&mut reg, Arc::new(client));
        }
        other => panic!("no registry for {other}"),
    }
    reg
}

fn request(row: &Row) -> Value {
    let params = json!({ "name": row.tool, "arguments": row.args });
    json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params })
}

/// Calls the tool of a row. Returns its text, as an error if the tool failed.
async fn call(row: &Row, base: &str, audit_file: &Path) -> Result<String, String> {
    let reg = registry(&row.server, base, audit_file);
    let request: JsonRpcRequest = serde_json::from_value(request(row)).unwrap();
    let answer = reg.dispatch(&row.server, "0.1.0", request).await.unwrap();
    let result = answer
        .result
        .unwrap_or_else(|| panic!("{:?}", answer.error));
    let text = result["content"][0]["text"].as_str().unwrap().to_string();
    match result["isError"] == true {
        true => Err(text),
        false => Ok(text),
    }
}

/// Calls the tool of a row against an upstream in this mood.
/// Returns the answer, the upstream, and the audit lines at the end.
async fn run(row: &Row, mood: Mood) -> (Result<String, String>, Upstream, Vec<Value>) {
    let file = new_audit_file();
    let (up, base) = Upstream::start(mood, &file).await;
    let answer = call(row, &base, &file).await;
    let events = lines(&file);
    let _ = std::fs::remove_file(&file);
    (answer, up, events)
}

/// One `intent` line and one `result` line with the same id, about the same thing.
fn assert_pair(tool: &str, events: &[Value], outcome: &str) {
    assert_eq!(events.len(), 2, "{tool}: {events:?}");
    for (event, phase, outcome) in [
        (&events[0], "intent", "intent"),
        (&events[1], "result", outcome),
    ] {
        assert_eq!(event["phase"], phase, "{tool}: {event}");
        assert_eq!(event["outcome"], outcome, "{tool}: {event}");
    }
    assert!(events[0]["id"].is_string(), "{tool}");
    for same in ["id", "tool", "target", "action"] {
        assert_eq!(events[0][same], events[1][same], "{tool}: {same}");
    }
}

/// Every field of `expected` is in `actual` with the same value.
fn holds(actual: &Value, expected: &Value) -> bool {
    let (Value::Object(actual), Value::Object(expected)) = (actual, expected) else {
        return actual == expected;
    };
    let same = |(key, value)| actual.get(key).is_some_and(|a| holds(a, value));
    expected.iter().all(same)
}

#[test]
fn the_table_has_every_write_tool() {
    let tools = |server: &str| -> HashSet<String> {
        let rows = table().into_iter().filter(|row| row.server == server);
        rows.map(|row| row.tool).collect()
    };
    for server in table().iter().map(|row| &row.server) {
        let mut writes = registry(server, "http://192.0.2.1", &new_audit_file()).list();
        writes.retain(|tool| !tool.annotations.read_only_hint);
        let writes: HashSet<String> = writes.into_iter().map(|tool| tool.name).collect();
        assert_eq!(writes, tools(server), "{server}");
    }
}

#[tokio::test]
async fn every_write_logs_old_and_new_before_the_upstream_gets_it() {
    let mut ids = HashSet::new();
    for row in table() {
        let (tool, (answer, up, events)) = (&row.tool, run(&row, Mood::Normal).await);
        answer.unwrap_or_else(|error| panic!("{tool}: {error}"));
        assert!(!up.writes().is_empty(), "{tool}: nothing was sent");
        for lines in &up.writes() {
            assert_eq!(lines[..], events[..1], "{tool}: before the write");
        }
        assert_pair(tool, &events, "ok");
        for event in &events {
            let details = &event["details"];
            assert_eq!(details["old"], row.old, "{tool}: old");
            assert!(holds(&details["new"], &row.new), "{tool}: new");
            assert!(details.get("error").is_none(), "{tool}: error");
            assert!(!event.to_string().contains(HIDDEN), "{tool}: a secret");
        }
        assert!(ids.insert(events[0]["id"].clone()), "{tool}: same id again");
    }
}

#[tokio::test]
async fn a_refused_write_is_logged_as_an_error() {
    let inside = [
        "add_assets_to_album",
        "update_switch_port",
        "set_client_fixed_ip",
        "set_input_helper",
    ];
    for row in table() {
        let mut moods = vec![Mood::Refuses];
        moods.extend(
            inside
                .contains(&row.tool.as_str())
                .then_some(Mood::RefusesInside),
        );
        for mood in moods {
            let (tool, (answer, _, events)) = (&row.tool, run(&row, mood).await);
            assert_pair(tool, &events, "error");
            assert_eq!(events[1]["details"]["error"], answer.unwrap_err(), "{tool}");
            assert_eq!(events[1]["details"]["old"], row.old, "{tool}: old");
        }
    }
}

#[tokio::test]
async fn nothing_is_sent_if_the_intent_line_cannot_be_stored() {
    let folder = new_audit_file();
    std::fs::create_dir_all(&folder).unwrap();
    for row in table() {
        let (up, base) = Upstream::start(Mood::Normal, &folder.join("none")).await;
        let error = call(&row, &base, &folder).await.unwrap_err();
        assert!(error.contains("nothing was sent"), "{}: {error}", row.tool);
        assert!(up.writes().is_empty(), "{}: it was sent", row.tool);
    }
    let _ = std::fs::remove_dir(&folder);
}

/// The change was made. Whatever comes after that, the log does not say that it was not.
#[tokio::test]
async fn a_change_that_was_made_is_never_logged_as_an_error() {
    for row in table() {
        // The firewall tools look at what is there, the others cannot know.
        let (failed, unread) = match row.runs_to_the_end() {
            true => ("ok", "unknown"),
            false => ("unknown", "ok"),
        };
        for (mood, expected) in [
            (Mood::Fails, Some(failed)),
            (Mood::NoReadBack, Some(unread)),
            // Not every tool needs to understand the answer.
            (Mood::Half, None),
        ] {
            let (tool, (_, up, events)) = (&row.tool, run(&row, mood).await);
            assert!(!up.writes().is_empty(), "{tool}: nothing was sent");
            let outcome = events[1]["outcome"].as_str().unwrap();
            assert_ne!(outcome, "error", "{tool} {mood:?}");
            assert_eq!(outcome, expected.unwrap_or(outcome), "{tool} {mood:?}");
        }
    }
}

/// Some upstreams say in their answer which part of the change was one.
#[tokio::test]
async fn the_result_line_has_what_the_answer_says() {
    for (tool, field, said) in [
        ("add_assets_to_album", "already_there", "example"),
        ("call_service", "changed_during_call", "light.kitchen"),
    ] {
        let row = table().into_iter().find(|row| row.tool == tool).unwrap();
        let (_, _, events) = run(&row, Mood::Normal).await;
        assert!(events[0]["details"].get(field).is_none(), "{tool}");
        assert_eq!(events[1]["details"][field], json!([said]), "{tool}");
    }
}

/// A write does not show a secret of its upstream either, neither to the caller nor in the log.
#[tokio::test]
async fn a_write_shows_no_secret_of_the_upstream() {
    for row in table() {
        let (answer, _, events) = run(&row, Mood::Marked).await;
        let answer = answer.unwrap_or_else(|error| panic!("{}: {error}", row.tool));
        for shown in [json!(answer), json!(events)] {
            let shown = shown.to_string();
            assert!(!shown.contains(R5_SECRET_MARKER), "{}: a secret", row.tool);
        }
    }
}

/// What was not read is not told as an old value, neither as `null` nor as an empty list. And if
/// nobody knows whether a value is a secret, it is hidden.
#[tokio::test]
async fn an_old_value_that_cannot_be_read_is_unknown() {
    for row in table() {
        let (tool, (answer, up, events)) = (&row.tool, run(&row, Mood::Strange).await);
        assert_eq!(answer.is_err(), row.reads_first(), "{tool}");
        assert_eq!(up.writes().is_empty(), row.reads_first(), "{tool}");
        assert_eq!(events.is_empty(), row.reads_first(), "{tool}");
        let Some(intent) = events.first() else {
            continue;
        };
        let mut expected = row.old;
        if tool == "assign_document_tags" {
            expected = json!({ "tags": "unknown" });
        } else if row.server == "home-assistant-mcp" && expected.is_array() {
            for entity in expected.as_array_mut().unwrap() {
                entity["state"] = json!("unknown");
                entity["attributes"] = json!({});
            }
        } else if !up.reads().is_empty() {
            expected = json!("unknown");
        }
        assert_eq!(intent["details"]["old"], expected, "{tool}");
        assert!(!intent.to_string().contains(HIDDEN), "{tool}: a secret");
    }
}

/// Two calls change the same object at the same moment. What the second one reads as the old
/// value is what the first one has left.
#[tokio::test]
async fn calls_that_change_the_same_object_take_turns() {
    for row in table().iter().filter(|row| !row.runs_to_the_end()) {
        let file = new_audit_file();
        let (up, base) = Upstream::start(Mood::Slow(20), &file).await;
        let (one, two) = tokio::join!(call(row, &base, &file), call(row, &base, &file));
        assert!(one.is_ok() && two.is_ok(), "{}", row.tool);
        let reads = up.reads();
        let (first, second) = reads.split_at(reads.len() / 2);
        assert!(first.iter().all(|lines| *lines == 0), "{}", row.tool);
        assert!(second.iter().all(|lines| *lines == 2), "{}", row.tool);
        let _ = std::fs::remove_file(&file);
    }
}

/// The upstream takes the connection and closes it, so nobody knows what became of the write.
/// Without a connection it is certain that nothing did.
#[tokio::test]
async fn a_lost_answer_is_logged_as_unknown() {
    let (base, ..) = mcp_core::test_support::spawn_counting_tcp_upstream().await;
    for (base, outcome) in [(base.as_str(), "unknown"), ("http://127.0.0.1:1", "error")] {
        for row in table().iter().filter(|row| !row.reads_first()) {
            let file = new_audit_file();
            call(row, base, &file).await.unwrap_err();
            assert_pair(&row.tool, &lines(&file), outcome);
            let _ = std::fs::remove_file(&file);
        }
    }
}

struct NoProbe;

#[async_trait::async_trait]
impl HealthProbe for NoProbe {
    async fn check(&self) -> (bool, bool) {
        (true, true)
    }
}

/// The client leaves while the upstream still works on the write.
#[tokio::test]
async fn a_cut_connection_leaves_the_intent_line_and_an_unknown_result() {
    for row in table() {
        let (tool, file) = (&row.tool, new_audit_file());
        let goes_on = row.runs_to_the_end();
        let slow = Mood::Slow(if goes_on { 300 } else { 60_000 });
        let (up, base) = Upstream::start(slow, &file).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let config = ServerConfig::with_defaults(&row.server, "0.1.0", address, "example-token");
        let reg = registry(&row.server, &base, &file);
        let app = build_router(config, reg, Arc::new(NoProbe));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let body = request(&row).to_string();
        let head = format!(
            "POST /mcp HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer example-token\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all((head + &body).as_bytes()).await.unwrap();
        wait_for(tool, || !up.writes().is_empty()).await;
        drop(client);

        wait_for(tool, || lines(&file).len() == 2).await;
        assert_pair(tool, &lines(&file), if goes_on { "ok" } else { "unknown" });
        assert_eq!(
            up.writes()[0][..],
            lines(&file)[..1],
            "{tool}: before the write"
        );
        let _ = std::fs::remove_file(&file);
    }
}

async fn wait_for(what: &str, done: impl Fn() -> bool) {
    for _ in 0..2000 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("{what}: waited for nothing");
}
