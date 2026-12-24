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
use mcp_core::test_support::{checked, plant_markers, serve, try_arguments, R5_SECRET_MARKER};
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
["adguard-mcp", "toggle_protection", {"enabled": false, "confirm_protection_off": true}, {"enabled": true, "duration": 0}, {"enabled": false}],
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
["hetzner-mcp", "enable_server_protection", {"server_id": 101},
    {"delete": false, "rebuild": false}, {"delete": true, "rebuild": true}],
["hetzner-mcp", "disable_server_protection", {"server_id": 202, "confirm_server_name": "hel1"},
    {"delete": true, "rebuild": true}, {"delete": false, "rebuild": false}],

["home-assistant-mcp", "call_service",
    {"domain": "light", "service": "turn_on", "entity_id": "light.kitchen", "service_data": {"brightness_pct": 40}},
    [{"entity_id": "light.kitchen", "state": "on", "attributes": {"brightness": 120}}],
    {"brightness_pct": 40, "entity_id": "light.kitchen"}],
["home-assistant-mcp", "call_service",
    {"domain": "light", "service": "turn_off", "service_data": {"entity_id": ["light.missing", "light.kitchen"]}},
    [{"entity_id": "light.kitchen", "state": "on", "attributes": {"brightness": 120}},
     {"entity_id": "light.missing", "state": null, "attributes": {}}], {"entity_id": ["light.missing", "light.kitchen"]}],
["home-assistant-mcp", "call_service",
    {"domain": "light", "service": "turn_off", "entity_id": "light.kitchen", "service_data": {"area_id": "hall"}},
    [{"entity_id": "light.kitchen", "state": "on", "attributes": {"brightness": 120}}, "unknown"],
    {"area_id": "hall", "entity_id": "light.kitchen"}],
["home-assistant-mcp", "call_service", {"domain": "light", "service": "turn_off", "service_data": {"area_id": "hall"}},
    ["unknown"], {"area_id": "hall"}],
["home-assistant-mcp", "call_service",
    {"domain": "scene", "service": "turn_on", "entity_id": "scene.evening", "confirm_sensitive": true},
    [{"entity_id": "scene.evening", "state": "2026-12-01T10:00:00+00:00", "attributes": {}}], {"entity_id": "scene.evening"}],
["home-assistant-mcp", "call_service",
    {"domain": "lock", "service": "unlock", "entity_id": "lock.door", "confirm_sensitive": true, "service_data": {"Code": "example-hidden-2"}},
    [{"entity_id": "lock.door", "state": "locked", "attributes": {}}], {"Code": "[REDACTED]", "entity_id": "lock.door"}],
["home-assistant-mcp", "call_service",
    {"domain": "switch", "service": "turn_off", "entity_id": "switch.gpio_pin_4"},
    [{"entity_id": "switch.gpio_pin_4", "state": "on", "attributes": {}}], {"entity_id": "switch.gpio_pin_4"}],
["home-assistant-mcp", "call_service",
    {"domain": "climate", "service": "set_temperature", "entity_id": "climate.hall", "service_data": {"temperature": 21}},
    [{"entity_id": "climate.hall", "state": "heat", "attributes": {"fan_mode": "auto", "temperature": 19}}],
    {"temperature": 21}],
["home-assistant-mcp", "call_service",
    {"domain": "media_player", "service": "volume_set", "entity_id": "media_player.kitchen", "service_data": {"volume_level": 0.2}},
    [{"entity_id": "media_player.kitchen", "state": "playing", "attributes": {"source": "HDMI 1", "volume_level": 0.4}}],
    {"volume_level": 0.2, "entity_id": "media_player.kitchen"}],
["home-assistant-mcp", "set_input_helper", {"entity_id": "input_number.target", "value": 21.5},
    [{"entity_id": "input_number.target", "state": "19.0", "attributes": {}}], "args"],
["home-assistant-mcp", "set_input_helper", {"entity_id": "input_boolean.guests", "value": true},
    [{"entity_id": "input_boolean.guests", "state": "off", "attributes": {}}], "args"],
["home-assistant-mcp", "set_input_helper", {"entity_id": "input_text.shopping_list", "value": "Bread"},
    [{"entity_id": "input_text.shopping_list", "state": "Milk", "attributes": {"mode": "text"}}], "args"],
["home-assistant-mcp", "set_input_helper", {"entity_id": "input_text.gate_code", "value": "example-hidden-2"},
    [{"entity_id": "input_text.gate_code", "state": "[REDACTED]", "attributes": {"mode": "text"}}], {"value": "[REDACTED]"}],
["home-assistant-mcp", "set_input_helper", {"entity_id": "input_text.gate_code", "value": ""},
    [{"entity_id": "input_text.gate_code", "state": "[REDACTED]", "attributes": {"mode": "text"}}], {"value": ""}],
["home-assistant-mcp", "set_input_helper", {"entity_id": "input_text.new_pin", "value": "example-hidden-2"},
    [{"entity_id": "input_text.new_pin", "state": "", "attributes": {"mode": "text"}}], {"value": "[REDACTED]"}],
["home-assistant-mcp", "set_input_helper", {"entity_id": "input_text.guest_wifi", "value": "example-hidden-2"},
    [{"entity_id": "input_text.guest_wifi", "state": "[REDACTED]", "attributes": {"mode": "text"}}], {"value": "[REDACTED]"}],
["home-assistant-mcp", "call_service",
    {"domain": "input_text", "service": "set_value", "service_data": {"entity_id": ["input_text.guest", "input_text.missing"], "value": "example-hidden-2"}},
    [{"entity_id": "input_text.guest", "state": "[REDACTED]", "attributes": {"mode": "password"}},
     {"entity_id": "input_text.missing", "state": null, "attributes": {}}], {"value": "[REDACTED]"}],
["home-assistant-mcp", "call_service",
    {"domain": "input_text", "service": "set_value", "service_data": {"label_id": "doors", "value": "example-hidden-2"}},
    ["unknown"], {"label_id": "doors", "value": "[REDACTED]"}],
["home-assistant-mcp", "call_service",
    {"domain": "input_number", "service": "set_value", "service_data": {"entity_id": "input_number.target", "floor_id": "ground", "value": "example-hidden-2"}},
    [{"entity_id": "input_number.target", "state": "19.0", "attributes": {}}, "unknown"], {"floor_id": "ground", "value": "[REDACTED]"}],
["home-assistant-mcp", "call_service",
    {"domain": "number", "service": "set_value", "entity_id": "number.door", "service_data": {"value": "example-hidden-2"}},
    [{"entity_id": "number.door", "state": "[REDACTED]", "attributes": {}}], {"value": "[REDACTED]"}],
["home-assistant-mcp", "call_service",
    {"domain": "select", "service": "select_option", "entity_id": "select.door", "service_data": {"option": "example-hidden-2"}},
    [{"entity_id": "select.door", "state": "[REDACTED]", "attributes": {"options": "[REDACTED]"}}], {"option": "[REDACTED]"}],
["home-assistant-mcp", "call_service",
    {"domain": "input_select", "service": "set_options", "entity_id": "input_select.door_code", "service_data": {"options": ["example-hidden-2"]}},
    [{"entity_id": "input_select.door_code", "state": "[REDACTED]", "attributes": {"options": "[REDACTED]"}}], {"options": "[REDACTED]"}],
["home-assistant-mcp", "call_service",
    {"domain": "input_select", "service": "set_options", "entity_id": "input_select.house_mode", "service_data": {"options": ["home"]}},
    [{"entity_id": "input_select.house_mode", "state": "home", "attributes": {"options": ["home", "away"]}}], {"options": ["home"]}],
["home-assistant-mcp", "trigger_automation", {"entity_id": "automation.lights", "skip_condition": false, "confirm_sensitive": true},
    [{"entity_id": "automation.lights", "state": "on", "attributes": {}}], {"entity_id": "automation.lights", "skip_condition": false}],
["home-assistant-mcp", "run_script",
    {"entity_id": "script.evening", "variables": {"level": 3, "gate_code": "example-hidden-2"}, "confirm_sensitive": true},
    [{"entity_id": "script.evening", "state": "off", "attributes": {}}], {"variables": {"level": 3, "gate_code": "[REDACTED]"}}],

["immich-mcp", "create_album", {"album_name": "Summer"}, null, {"albumName": "Summer"}],
["immich-mcp", "add_assets_to_album",
    {"album_id": "22222222-2222-4222-8222-222222222222", "asset_ids": ["11111111-1111-4111-8111-111111111111"]},
    "unknown", {"ids": ["11111111-1111-4111-8111-111111111111"]}],

["nextcloud-mcp", "create_folder", {"path": "/Projects/2026"}, null, "args"],
["nextcloud-mcp", "create_share",
    {"path": "/Projects", "share_type": 3, "permissions": 1, "expire_date": "2030-01-01", "confirm_public_link": true, "note": "example-hidden"},
    null, {"path": "/Projects", "permissions": 1, "expire_date": "2030-01-01", "password_set": false, "note": {"bytes": 14}}],
["nextcloud-mcp", "create_share",
    {"path": "/Projects", "share_type": 3, "confirm_public_link": true, "password": "example-hidden"},
    null, {"path": "/Projects", "permissions": 1, "expire_date": null, "password_set": true}],
["nextcloud-mcp", "delete_share", {"share_id": 17},
    {"path": "/Projects", "share_type": 3, "share_with": "[REDACTED]", "permissions": 1, "expiration": null}, null],
["nextcloud-mcp", "delete_share", {"share_id": 18},
    {"path": "/Projects", "share_type": 1, "share_with": "family", "permissions": 31, "expiration": null}, null],
["nextcloud-mcp", "delete_share", {"share_id": 19},
    {"path": "/Projects", "share_type": 3, "share_with": null, "permissions": 1, "expiration": null}, null],
["nextcloud-mcp", "move_path", {"source_path": "/a.txt", "destination_path": "/b.txt"},
    {"path": "/a.txt"}, {"path": "/b.txt", "overwrite": false}],

["paperless-mcp", "update_document_metadata", {"document_id": 7, "title": "New title", "correspondent_id": 4},
    {"title": "Old title", "correspondent": 3}, {"title": "New title", "correspondent": 4}],
["paperless-mcp", "assign_document_tags", {"document_id": 7, "tag_ids": [5]}, {"tags": [1, 2]}, {"tags": [1, 2, 5]}],
["paperless-mcp", "assign_document_tags", {"document_id": 7, "tag_ids": [5], "mode": "set"}, {"tags": [1, 2]}, {"tags": [5]}],
["paperless-mcp", "create_tag", {"name": "receipts"}, null, "args"],

["proxmox-mcp", "proxmox_vm_power", {"node": "pve01", "vmid": 100, "action": "reboot"}, {"status": "running"}, "args"],
["proxmox-mcp", "proxmox_container_power", {"node": "pve01", "vmid": 101, "action": "start"}, {"status": "stopped"}, "args"],
["proxmox-mcp", "proxmox_container_power", {"node": "pve01", "vmid": 101, "action": "shutdown", "timeout": 60}, {"status": "stopped"}, "args"],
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
["unifi-mcp", "create_firewall_policy",
    {"name": "Allow ports", "action_type": "ALLOW", "ip_protocol": "TCP", "source_zone_id": "aaaaaaaa-0000-4000-8000-000000000001", "destination_zone_id": "bbbbbbbb-0000-4000-8000-000000000002"},
    null, {"name": "Allow ports"}],
["unifi-mcp", "update_firewall_policy", {"policy_id": "user-1", "enabled": false}, {"enabled": true}, {"enabled": false}],
["unifi-mcp", "update_firewall_policy", {"policy_id": "user-1", "action_type": "ALLOW", "allow_return_traffic": false},
    {"action": {"type": "BLOCK"}}, {"action": {"type": "ALLOW", "allowReturnTraffic": false}}],
["unifi-mcp", "delete_firewall_policy", {"policy_id": "user-1"},
    {"id": "user-1", "index": 1, "metadata": {"origin": "USER_DEFINED"}, "name": "Printer", "enabled": true, "description": {"bytes": 14},
     "loggingEnabled": true, "action": {"type": "BLOCK"}, "source": {"zoneId": "aaaaaaaa-0000-4000-8000-000000000001"},
     "destination": {"zoneId": "bbbbbbbb-0000-4000-8000-000000000002"}, "ipProtocolScope": {"ipVersion": "IPV4"}}, null],
["unifi-mcp", "update_switch_port", {"device_name_or_mac": "example-switch", "port_idx": 2, "native_network_id": "net-new"},
    {"port_idx": 2, "native_networkconf_id": "net-old", "poe_mode": "auto"},
    {"port_idx": 2, "native_networkconf_id": "net-new", "poe_mode": "auto"}],
["unifi-mcp", "update_switch_port", {"device_name_or_mac": "example-switch", "port_idx": 3, "poe_mode": "off"},
    null, {"port_idx": 3, "poe_mode": "off"}],
["unifi-mcp", "update_switch_port", {"device_name_or_mac": "example-switch", "port_idx": 2, "native_vlan_id": 20},
    {"port_idx": 2, "native_networkconf_id": "net-old", "poe_mode": "auto"},
    {"port_idx": 2, "native_networkconf_id": "net-new", "poe_mode": "auto"}],
["unifi-mcp", "set_client_fixed_ip", {"mac_address": "aa:bb:cc:dd:ee:ff", "fixed_ip": "192.0.2.50"},
    {"use_fixedip": true, "fixed_ip": "192.0.2.10", "network_id": "net-old", "name": "lab-host",
     "local_dns_record": "lab.example.com", "local_dns_record_enabled": true},
    {"use_fixedip": true, "fixed_ip": "192.0.2.50"}]
]"#;

/// A value for each argument that stands in no row, if the schema of its tool does not name one.
const MORE: &str = r##"{
"asset_ids": ["11111111-1111-4111-8111-111111111111"], "color": "#2b6cb0", "description": "lab", "name": "lab", "reason": "lab",
"source_ips": ["192.0.2.7"], "source_network_ids": ["cccccccc-0000-4000-8000-000000000003"], "source_ports": [443],
"destination_ips": ["192.0.2.0/24"], "destination_network_ids": ["cccccccc-0000-4000-8000-000000000003"], "destination_ports": ["80-81"],
"site_id": "site-1", "site_ref": "default", "network_id": "net-new", "local_dns_record": "lab.example.com",
"port_name": "lab", "port_profile_id": "profile-1", "share_with": "family"
}"##;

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
"/servers/202": {"server": {"id": 202, "name": "hel1", "protection": {"delete": true, "rebuild": true}}},
"/api/states/light.kitchen": {"state": "on", "attributes":
    {"brightness": 120, "effect_list": ["rainbow"], "entity_picture": "/a?token=example-hidden"}},
"/api/states/scene.evening": {"state": "2026-12-01T10:00:00+00:00", "attributes": {}},
"/api/states/automation.lights": {"state": "on", "attributes": {}},
"/api/states/script.evening": {"state": "off", "attributes": {}},
"/api/states/lock.door": {"state": "locked", "attributes": {}},
"/api/states/switch.gpio_pin_4": {"state": "on", "attributes": {}},
"/api/states/climate.hall": {"state": "heat", "attributes": {"temperature": 19, "fan_mode": "auto", "hvac_modes": ["heat"]}},
"/api/states/media_player.kitchen": {"state": "playing", "attributes": {"volume_level": 0.4, "source": "HDMI 1",
    "media_content_id": "http://192.0.2.5/example-hidden/a.m3u8", "media_title": "http://192.0.2.5/a?s=example-hidden"}},
"/api/states/number.door": {"state": "example-hidden", "attributes": {"friendly_name": "Door PIN"}},
"/api/states/select.door": {"state": "example-hidden", "attributes": {"friendly_name": "Door PIN", "options": ["example-hidden"]}},
"/api/states/input_boolean.guests": {"state": "off", "attributes": {}},
"/api/states/input_number.target": {"state": "19.0", "attributes": {}},
"/api/states/input_select.door_code": {"state": "example-hidden", "attributes": {"options": ["example-hidden"]}},
"/api/states/input_select.house_mode": {"state": "home", "attributes": {"options": ["home", "away"]}},
"/api/states/input_text.shopping_list": {"state": "Milk", "attributes": {"mode": "text", "friendly_name": "Shopping"}},
"/api/states/input_text.gate_code": {"state": "example-hidden", "attributes": {"mode": "text"}},
"/api/states/input_text.new_pin": {"state": "", "attributes": {"mode": "text"}},
"/api/states/input_text.guest_wifi": {"state": "example-hidden", "attributes": {"mode": "text", "friendly_name": "WiFi password"}},
"/api/states/input_text.guest": {"state": "example-hidden", "attributes": {"mode": "password"}},
"/ocs/v2.php/apps/files_sharing/api/v1/shares/17": {"ocs": {"meta": {"status": "ok", "statuscode": 200}, "data": [{"path": "/Projects", "share_type": 3,
    "permissions": 1, "expiration": null, "url": "https://cloud.example.com/s/example-hidden", "share_with": "example-hidden"}]}},
"/ocs/v2.php/apps/files_sharing/api/v1/shares/18": {"ocs": {"meta": {"status": "ok", "statuscode": 200}, "data": [{"path": "/Projects", "share_type": 1,
    "permissions": 31, "expiration": null, "share_with": "family"}]}},
"/ocs/v2.php/apps/files_sharing/api/v1/shares/19": {"ocs": {"meta": {"status": "ok", "statuscode": 200}, "data": [{"path": "/Projects", "share_type": 3,
    "permissions": 1, "expiration": null, "share_with": null}]}},
"/api/documents/7/": {"title": "Old title", "correspondent": 3, "tags": [1, 2]},
"/api2/json/nodes/pve01/qemu/100/status/current": {"data": {"status": "running"}},
"/api2/json/nodes/pve01/lxc/101/status/current": {"data": {"status": "stopped"}},
"/api2/json/nodes/pve01/qemu/100/snapshot": {"data": [{"name": "current"},
    {"name": "before", "snaptime": 1700000000, "description": "example-hidden"}]},
"/proxy/network/integration/v1/info": {"applicationVersion": "11.1.65"},
"/proxy/network/api/s/default/stat/device": {"data": [{"_id": "dev-1", "name": "example-switch",
    "port_table": [{"port_idx": 2, "is_uplink": false, "aggregated_by": false, "mac_table": [{"hostname": "example-hidden"}]},
        {"port_idx": 3, "is_uplink": false, "aggregated_by": false}],
    "port_overrides": [{"port_idx": 1}, {"port_idx": 2, "native_networkconf_id": "net-old", "poe_mode": "auto"}]}]},
"/proxy/network/api/s/default/rest/networkconf": {"data": [
    {"_id": "net-old", "name": "Lab", "purpose": "corporate", "vlan": 10, "vlan_enabled": true},
    {"_id": "net-new", "name": "IoT", "purpose": "corporate", "vlan": 20, "vlan_enabled": true}]},
"/proxy/network/api/s/default/rest/portconf": {"data": [{"_id": "profile-1", "name": "Lab"}]},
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
        let tools = "disable_server_protection change_server_type delete_server add_custom_rule";
        let adds_tags = self.tool == "assign_document_tags" && self.args.get("mode").is_none();
        self.server == "unifi-mcp" || adds_tags || tools.split(' ').any(|tool| tool == self.tool)
    }

    /// A write of a firewall policy or a switch port goes on when its caller is gone.
    fn runs_to_the_end(&self) -> bool {
        self.tool.ends_with("_firewall_policy") || self.tool == "update_switch_port"
    }

    /// What the server takes as a good answer to a write, next to data: no body, or a plain text.
    fn accepts(&self) -> (bool, bool) {
        let webdav = ["create_folder", "move_path"].contains(&self.tool.as_str());
        let text =
            ["adguard-mcp", "evcc-mcp", "home-assistant-mcp"].contains(&self.server.as_str());
        let data = ["nextcloud-mcp", "proxmox-mcp"].contains(&self.server.as_str());
        // Only the entries of this one say what was added.
        let entries = self.tool == "add_assets_to_album";
        (webdav || !data && !entries, webdav || text)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mood {
    Normal,
    /// A write gets HTTP 400. Home Assistant repeats the request in it.
    Refuses,
    /// A write gets HTTP 200 with a no inside.
    RefusesInside,
    /// A write is done and gets HTTP 500.
    Fails,
    /// A write is done and gets HTTP 200 with this text.
    Says(&'static str),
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
    /// The switch as it is now, so a port write can be read back.
    device: Arc<Mutex<Value>>,
}

impl Upstream {
    /// A write has to fit what the vendor publishes. Home Assistant has no API file.
    async fn start(mood: Mood, server: &str, audit_file: &Path) -> (Self, String) {
        let rows = table().into_iter();
        let mut policies = rows.filter(|row| row.tool == "delete_firewall_policy");
        let mut policy = policies.next().unwrap().old;
        policy["description"] = json!(HIDDEN);
        let stored: Value = serde_json::from_str(STORED).unwrap();
        let device = stored["/proxy/network/api/s/default/stat/device"].clone();
        let upstream = Self {
            mood,
            audit_file: audit_file.to_path_buf(),
            writes: Arc::default(),
            reads: Arc::default(),
            policies: Arc::new(Mutex::new([("user-1".to_string(), policy)].into())),
            device: Arc::new(Mutex::new(device)),
        };
        let mut app = Router::new().fallback(answer).with_state(upstream.clone());
        if server != "home-assistant-mcp" {
            let crates = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
            app = checked(&format!("{crates}/{server}/openapi"), app);
        }
        (upstream, serve(app).await)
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
            Mood::Refuses if path.starts_with("/api/services/") => {
                return (StatusCode::BAD_REQUEST, body).into_response()
            }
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
    } else if path == "/proxy/network/api/s/default/stat/device" && method == Method::GET {
        Some(up.device.lock().unwrap().clone())
    } else if path == "/proxy/network/api/s/default/rest/device/dev-1" {
        let mut sent: Value = serde_json::from_slice(&body).unwrap();
        up.device.lock().unwrap()["data"][0]["port_overrides"] = sent["port_overrides"].take();
        Some(json!({ "meta": { "rc": "ok" } }))
    } else if method == Method::GET {
        let stored: Value = serde_json::from_str(STORED).unwrap();
        stored.get(path).cloned()
    } else if path.starts_with("/api/services/") {
        let light = |state| json!({ "entity_id": "light.kitchen", "state": state, "attributes": { "entity_picture": HIDDEN } });
        let state = |id, state: &str| json!({ "entity_id": id, "state": state, "attributes": {} });
        // The sensor shows the code of the request, or else the one of the helper.
        let (request, code) = (String::from_utf8_lossy(&body), format!("{HIDDEN}-1"));
        let shown: &str = if request.contains(HIDDEN) {
            &request
        } else {
            &code
        };
        let codes = [
            state("number.code", &code),
            state("sensor.shows_the_code", shown),
        ];
        Some(json!([light("on"), codes[0], codes[1], light("off")]))
    } else if path.starts_with("/ocs/") {
        // The answer to a new link has more fields, these are the ones that matter for the log.
        // Recorded from Nextcloud 33.0.3 on 24 December 2026, the hash of the password is in two.
        let link = json!({ "id": "8", "share_type": 3, "permissions": 17, "expiration": "2030-01-01 23:59:59",
            "url": HIDDEN, "token": HIDDEN, "password": HIDDEN, "share_with": HIDDEN });
        let data = if method == Method::POST {
            link
        } else {
            json!([])
        };
        let meta = json!({ "status": "ok", "statuscode": 200, "message": "OK" });
        Some(json!({ "ocs": { "meta": meta, "data": data } }))
    } else {
        let action = json!({ "id": 7, "status": "running" });
        Some(json!({ "data": "example", "action": action, "image": { "id": 8 } }))
    };
    match up.mood {
        Mood::Fails if method != Method::GET => {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
        Mood::Says(text) if method != Method::GET => return text.into_response(),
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
    let result = answer.result.expect("a result");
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
    let (up, base) = Upstream::start(mood, &row.server, &file).await;
    let answer = call(row, &base, &file).await;
    let events = lines(&file);
    let _ = std::fs::remove_file(&file);
    (answer, up, events)
}

/// One `intent` line and one `result` line with the same id, about the same thing.
fn assert_pair(tool: &str, events: &[Value], outcome: &str) {
    assert_eq!(events.len(), 2, "{tool}");
    for (event, phase, outcome) in [
        (&events[0], "intent", "intent"),
        (&events[1], "result", outcome),
    ] {
        assert_eq!(event["phase"], phase, "{tool}");
        assert_eq!(event["outcome"], outcome, "{tool}");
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

/// What a write tool takes is what the vendor publishes, argument by argument.
#[tokio::test]
async fn every_argument_fits_what_the_vendor_publishes() {
    let (more, mut passed) = (serde_json::from_str(MORE).unwrap(), BTreeMap::new());
    for row in table() {
        let tools = registry(&row.server, "http://192.0.2.1", &new_audit_file()).list();
        let tool = tools.iter().find(|tool| tool.name == row.tool).unwrap();
        let call = |args| {
            let row = Row {
                args,
                ..row.clone()
            };
            async move { run(&row, Mood::Normal).await.0.map(Value::from) }
        };
        try_arguments(tool, &row.args, &more, &mut passed, call).await;
    }
    passed.retain(|_, passed| !*passed);
    // A public link has no receiver, so this one is always refused.
    let never = Vec::from_iter(passed.into_keys());
    assert_eq!(never, ["create_share: share_with"]);
}

#[tokio::test]
async fn every_write_logs_old_and_new_before_the_upstream_gets_it() {
    let mut ids = HashSet::new();
    for row in table() {
        let (tool, (answer, up, events)) = (&row.tool, run(&row, Mood::Normal).await);
        assert!(answer.is_ok(), "{tool}: {answer:?}");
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
    // A service of Home Assistant can have several steps, and one of them was refused.
    let in_steps = ["call_service", "run_script", "trigger_automation"];
    for row in table() {
        let tool = row.tool.as_str();
        let mut moods = vec![Mood::Refuses];
        moods.extend(inside.contains(&tool).then_some(Mood::RefusesInside));
        for mood in moods {
            let (answer, _, events) = run(&row, mood).await;
            let certain = !in_steps.contains(&tool);
            assert_pair(tool, &events, if certain { "error" } else { "unknown" });
            let error = answer.unwrap_err();
            assert_eq!(events[1]["details"]["error"], error, "{tool}");
            assert_eq!(events[1]["details"]["old"], row.old, "{tool}: old");
            assert!(!error.contains(HIDDEN), "{tool}: a secret");
            // The rest of the answer stays.
            let has_rest = tool != "run_script" || error.contains("script.evening");
            assert!(has_rest, "{tool}: the entity");
        }
    }
}

#[tokio::test]
async fn nothing_is_sent_if_the_intent_line_cannot_be_stored() {
    let folder = new_audit_file();
    std::fs::create_dir_all(&folder).unwrap();
    for row in table() {
        let (up, base) = Upstream::start(Mood::Normal, &row.server, &folder.join("none")).await;
        let error = call(&row, &base, &folder).await.unwrap_err();
        assert!(error.contains("nothing was sent"), "{}", row.tool);
        assert!(up.writes().is_empty(), "{}: it was sent", row.tool);
    }
    let _ = std::fs::remove_dir(&folder);
}

/// The change was made. Whatever comes after that, the log does not say that it was not.
#[tokio::test]
async fn a_change_that_was_made_is_never_logged_as_an_error() {
    for row in table() {
        // The same tools look at what is there, the others cannot know.
        let looks = row.runs_to_the_end();
        let (empty, text) = row.accepts();
        for (mood, is_known) in [
            (Mood::Fails, looks),
            (Mood::NoReadBack, !looks),
            (Mood::Says("{\"data\": \"exam"), looks),
            (Mood::Says("<html>Sign in</html>"), looks),
            (Mood::Says(""), looks || empty),
            (Mood::Says("OK"), looks || text),
        ] {
            let (tool, (answer, up, events)) = (&row.tool, run(&row, mood).await);
            assert!(!up.writes().is_empty(), "{tool}: nothing was sent");
            let outcome = if is_known { "ok" } else { "unknown" };
            assert_eq!(events[1]["outcome"], outcome, "{tool} {mood:?}");
            assert_eq!(answer.is_ok(), is_known, "{tool} {mood:?}");
            let tells = |error: String| error.contains("the change may have been made");
            assert!(looks || answer.err().is_none_or(tells), "{tool} {mood:?}");
        }
    }
}

/// What an upstream says in its answer, and what the old and the new value do not say.
#[tokio::test]
async fn the_result_line_has_what_the_answer_says() {
    let changed = json!([
        { "entity_id": "light.kitchen", "state": "off", "attributes": {} },
        { "entity_id": "number.code", "state": "[REDACTED]", "attributes": {} },
        { "entity_id": "sensor.shows_the_code", "state": "[REDACTED]", "attributes": {} }
    ]);
    let rewrite = json!({ "domain": "nas.example.com", "answer": "192.0.2.5" });
    let link = json!({ "share_id": "8", "permissions": 17, "expiration": "2030-01-01 23:59:59", "protected": true });
    for (tool, field, said) in [
        ("add_assets_to_album", "already_there", json!(["example"])),
        ("call_service", "changed_during_call", changed),
        ("power_action_server", "action_id", json!(7)),
        ("power_action_server", "action_status", json!("running")),
        ("create_server_snapshot", "image_id", json!(8)),
        ("proxmox_vm_power", "upid", json!("example")),
        ("proxmox_delete_snapshot", "upid", json!("example")),
        ("create_folder", "status", json!(200)),
        ("create_share", "made", link),
        ("move_path", "status", json!(200)),
        ("delete_rewrite", "args", rewrite),
        ("update_firewall_policy", "policy_name", json!("Printer")),
    ] {
        let row = table().into_iter().find(|row| row.tool == tool).unwrap();
        let (_, _, events) = run(&row, Mood::Normal).await;
        assert_eq!(events[1]["details"][field], said, "{tool}");
    }
}

/// A write does not show a secret of its upstream either, neither to the caller nor in the log.
#[tokio::test]
async fn a_write_shows_no_secret_of_the_upstream() {
    for row in table() {
        let (answer, _, events) = run(&row, Mood::Marked).await;
        assert!(answer.is_ok(), "{}", row.tool);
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
        if row.reads_first() {
            // Only the guard of hetzner-mcp writes down that it said no.
            let blocked = events.iter().filter(|line| line["outcome"] == "blocked");
            let expected = usize::from(row.server == "hetzner-mcp");
            assert_eq!([events.len(), blocked.count()], [expected; 2], "{tool}");
            continue;
        }
        let intent = &events[0];
        let mut expected = row.old;
        if tool == "assign_document_tags" {
            expected = json!({ "tags": "unknown" });
        } else if row.server == "home-assistant-mcp" {
            for entity in expected.as_array_mut().unwrap().iter_mut() {
                if entity != "unknown" {
                    entity["state"] = json!("unknown");
                    entity["attributes"] = json!({});
                }
            }
        } else if !up.reads().is_empty() {
            expected = json!("unknown");
        }
        assert_eq!(intent["details"]["old"], expected, "{tool}");
        assert!(!intent.to_string().contains(HIDDEN), "{tool}: a secret");
    }
}

/// A stop must not wait for the movement that it stops, so two calls go out side by side. Only what
/// replaces a whole list waits, and then the second call reads what the first one has written.
#[tokio::test]
async fn only_a_write_that_replaces_a_list_waits_for_the_one_before() {
    let lists = ["add_custom_rule", "assign_document_tags"];
    for row in table().iter().filter(|row| !row.runs_to_the_end()) {
        let (tool, file) = (&row.tool, new_audit_file());
        let waits = lists.contains(&tool.as_str());
        let slow = Mood::Slow(if waits { 50 } else { 60_000 });
        let (up, base) = Upstream::start(slow, &row.server, &file).await;
        tokio::select! {
            _ = async { tokio::join!(call(row, &base, &file), call(row, &base, &file)) } => {}
            () = wait_for(tool, || up.writes().len() == 2) => {}
        }
        let before = &up.writes()[1];
        let results = before.iter().filter(|line| line["phase"] == "result");
        assert_eq!(results.count(), usize::from(waits), "{tool}");
        let read_again = up.reads().last() == Some(&2);
        assert_eq!(
            read_again, waits,
            "{tool}: the read before the second write"
        );
        let _ = std::fs::remove_file(&file);
    }
}

/// A public link without the confirm, or with neither an expiry date nor a password: one line, and
/// nothing is sent.
#[tokio::test]
async fn a_refused_link_is_in_the_log() {
    for missing in ["confirm_public_link", "expire_date"] {
        let mut rows = table().into_iter();
        let mut row = rows.find(|row| row.tool == "create_share").unwrap();
        row.args.as_object_mut().unwrap().remove(missing);
        let (answer, up, events) = run(&row, Mood::Normal).await;
        assert!(answer
            .unwrap_err()
            .contains("confirm_public_link=true and an expiry date or a password"));
        assert!(up.writes().is_empty(), "{missing}: it was sent");
        assert_eq!(events.len(), 1, "{missing}");
        assert_eq!(events[0]["outcome"], "refused", "{missing}");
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

/// The client leaves while the upstream still works on the write. In the first row the time limit
/// of the server is over.
#[tokio::test]
async fn a_cut_connection_leaves_the_intent_line_and_an_unknown_result() {
    for (number, row) in table().into_iter().enumerate() {
        let (tool, file) = (&row.tool, new_audit_file());
        let goes_on = row.runs_to_the_end();
        let slow = Mood::Slow(if goes_on { 300 } else { 60_000 });
        let (up, base) = Upstream::start(slow, &row.server, &file).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut config =
            ServerConfig::with_defaults(&row.server, "0.1.0", address, "example-token");
        if number == 0 {
            config.request_timeout = Duration::from_secs(2);
        }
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
        let _stays = (number == 0).then_some(client);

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
