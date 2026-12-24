//! R14: the check of the fake upstreams refuses what a vendor does not publish.

use std::collections::BTreeMap;

use axum::http::header::CONTENT_TYPE;
use axum::http::Request;
use mcp_core::openapi_check::check_request;
use serde_json::Value;

/// Server, request, headers, body, and a part of the error. A body that is a text is a form. A row with
/// `null` at the end is right.
const REQUESTS: &str = r##"[
["adguard-mcp", "GET /status", {}, null, "is not in the extract"],
["adguard-mcp", "GET /control/querylog?limit=many", {}, null, "query.limit is not of type integer"],
["adguard-mcp", "GET /control/querylog?limit=-1", {}, null, "query.limit is outside minimum"],
["adguard-mcp", "GET /control/querylog?response_status=Blocked", {}, null, "query.response_status: \"Blocked\" is not published"],
["adguard-mcp", "GET /control/querylog?reason=Rewrite,Blocked", {}, null, "query.reason[1]: \"Blocked\" is not published"],
["adguard-mcp", "GET /control/querylog?status=blocked", {}, null, "query.status is not published"],
["adguard-mcp", "POST /control/protection", {}, null, "body is not of type object"],
["adguard-mcp", "POST /control/protection", {}, {"duration": 5}, "body.enabled is missing"],
["adguard-mcp", "POST /control/protection", {}, {"enabled": "true"}, "body.enabled is not of type boolean"],
["adguard-mcp", "POST /control/protection", {}, {"enabled": 1}, "body.enabled is not of type boolean"],
["adguard-mcp", "POST /control/filtering/set_rules", {}, {"rules": "a,b"}, "body.rules is not of type array"],
["adguard-mcp", "POST /control/rewrite/add", {}, "domain=a&answer=b", "takes JSON"],
["adguard-mcp", "PUT /control/protection", {}, {"enabled": true}, "is not in the extract"],
["adguard-mcp", "POST /control/protection", {"Content-Type": "text/plain"}, {"enabled": true}, "body is not of type object"],

["evcc-mcp", "POST /api/loadpoints/2/mode/solar", {}, null, "path.mode: \"solar\" is not published"],
["evcc-mcp", "POST /api/loadpoints/0/mode/pv", {}, null, "path.id is outside minimum"],
["evcc-mcp", "POST /api/loadpoints/2/phases/2", {}, null, "path.phases: \"2\" is not published"],
["evcc-mcp", "POST /api/prioritysoc/101", {}, null, "path.soc is outside minimum and maximum"],
["evcc-mcp", "POST /api/batterygridchargelimit/cheap", {}, null, "path.cost is not of type number"],
["evcc-mcp", "POST /api/batterygridchargelimit/0.25", {}, {"cost": 0.25}, "takes no body"],
["evcc-mcp", "POST /api/vehicles/%20/plan/soc/80/2030-01-01T07:00:00Z", {}, null, "path.name does not match"],
["evcc-mcp", "POST /api/vehicles/car1/plan/soc/80/2030-01-01", {}, null, "path.timestamp is not a date with a time"],
["evcc-mcp", "POST /api/vehicles/car1/plan/repeating", {}, [{"weekdays": [1], "time": "07:30", "soc": 80, "active": true}], "evcc-0.320.0: body[0].tz is missing"],
["evcc-mcp", "POST /api/vehicles/car1/plan/repeating", {}, [{"weekdays": [1], "time": "07:30", "tz": "UTC", "active": true}], "body[0].soc is missing"],
["evcc-mcp", "GET /api/sessions?month=13", {}, null, "query.month is outside minimum and maximum"],

["hetzner-mcp", "GET /actions", {}, null, "is not in the extract"],
["hetzner-mcp", "GET /servers/7/metrics?type=cpu&start=2026-12-24T00:00:00Z", {}, null, "query.end is missing"],
["hetzner-mcp", "GET /servers/7/metrics?type=cpu,memory&start=a&end=b", {}, null, "query.type[1]: \"memory\" is not published"],
["hetzner-mcp", "GET /servers?per_page=51", {}, null, "query.per_page is outside minimum and maximum"],
["hetzner-mcp", "POST /servers/7/actions/change_type", {}, {"server_type": "cx22"}, "body.upgrade_disk is missing"],
["hetzner-mcp", "POST /servers/7/actions/change_protection", {}, {"delete": "yes"}, "body.delete is not of type boolean"],
["hetzner-mcp", "POST /servers/7/actions/create_image", {}, {"type": "image"}, "body.type: \"image\" is not published"],

["immich-mcp", "GET /api/albums?shared=true", {}, null, "query.shared is not published"],
["immich-mcp", "GET /api/albums?isShared=1", {}, null, "query.isShared is not of type boolean"],
["immich-mcp", "GET /api/people?isHidden=true", {}, null, "immich-3.0.0: query.isHidden is not published"],
["immich-mcp", "PUT /api/albums/a/assets", {}, {"ids": ["a"]}, "body.ids[0] is not a UUID"],
["immich-mcp", "POST /api/search/metadata", {}, {"size": "25"}, "body.size is not of type integer"],
["immich-mcp", "POST /api/search/metadata", {}, {"takenAfter": "2026-07-01"}, "body.takenAfter is not a date with a time"],
["immich-mcp", "POST /api/search/metadata", {}, {"albumId": "a"}, "body.albumId is not published"],
["immich-mcp", "POST /api/search/metadata", {}, {"city": 5}, "body.city is not of type string"],
["immich-mcp", "POST /api/search/metadata", {}, {"city": null}, null],

["metrics-mcp", "GET /query?query=up", {}, null, "is not in the extract"],
["metrics-mcp", "GET /api/v1/query", {}, null, "query.query is missing"],
["metrics-mcp", "GET /api/v1/query?query=up&time=now", {}, null, "query.time matches none of the published variants"],
["metrics-mcp", "GET /api/v1/query?query=up&timeout=5+seconds", {}, null, "query.timeout matches none of the published variants"],
["metrics-mcp", "GET /api/v1/query?query=up&timeout=5s&time=1766534400.5", {}, null, null],

["nextcloud-mcp", "GET /ocs/v2.php/apps/files_sharing/api/v1/shares?format=json", {}, null, "header.OCS-APIRequest is missing"],
["nextcloud-mcp", "GET /ocs/v1.php/cloud/users?format=xml", {"OCS-APIRequest": "true"}, null, "query.format: \"xml\" is not published"],
["nextcloud-mcp", "POST /ocs/v2.php/apps/files_sharing/api/v1/shares", {"OCS-APIRequest": "true"}, {"path": "/a"}, "takes a form"],
["nextcloud-mcp", "POST /ocs/v2.php/apps/files_sharing/api/v1/shares", {"OCS-APIRequest": "true"}, "path=%2Fa&shareType=link", "body.shareType is not of type integer"],
["nextcloud-mcp", "MOVE /remote.php/dav/files/alice/a", {"Destination": "/b", "Overwrite": "F"}, null, "header.Destination does not match"],
["nextcloud-mcp", "PROPFIND /remote.php/dav/files/alice/a", {"Depth": "infinity"}, "x", "header.Depth: \"infinity\" is not published"],
["nextcloud-mcp", "GET /remote.php/dav/files/alice/a", {}, null, "is not in the extract"],

["paperless-mcp", "GET /api/documents", {}, null, "is not in the extract"],
["paperless-mcp", "GET /api/documents/?page=first", {}, null, "query.page is not of type integer"],
["paperless-mcp", "PATCH /api/documents/7/", {}, {"tags": "1,2"}, "body.tags is not of type array"],
["paperless-mcp", "PATCH /api/documents/7/", {}, {"created": "24.12.2026"}, "body.created is not a date"],
["paperless-mcp", "POST /api/tags/", {}, {"name": "a", "color": "#2b6cb0ff"}, "body.color is outside minLength and maxLength"],
["paperless-mcp", "POST /api/tags/", {}, {"name": "a", "matching_algorithm": 7}, "body.matching_algorithm: 7 is not published"],

["proxmox-mcp", "GET /nodes", {}, null, "is not in the extract"],
["proxmox-mcp", "GET /api2/json/nodes/pve01/qemu/99/config", {}, null, "path.vmid is outside minimum and maximum"],
["proxmox-mcp", "GET /api2/json/nodes/pve01/disks/smart?disk=sda", {}, null, "query.disk does not match"],
["proxmox-mcp", "POST /api2/json/nodes/pve01/qemu/100/snapshot", {}, null, "body is not of type object"],
["proxmox-mcp", "POST /api2/json/nodes/pve01/qemu/100/snapshot", {}, "snapname=a&vmstate=true", "body.vmstate is not of type integer"],
["proxmox-mcp", "POST /api2/json/nodes/pve01/lxc/101/snapshot", {}, "snapname=a&vmstate=1", "body.vmstate is not published"],
["proxmox-mcp", "POST /api2/json/nodes/pve01/qemu/100/status/shutdown", {}, {"timeout": 60}, "takes a form"],
["proxmox-mcp", "POST /api2/json/nodes/pve01/qemu/100/status/shutdown", {}, null, null],

["unifi-mcp", "GET /v1/ea/isp-metrics/5m", {}, null, "is not in the extract"],
["unifi-mcp", "GET /proxy/network/integration/v1/sites/a/devices?limit=500", {}, null, "query.limit is outside minimum and maximum"],
["unifi-mcp", "GET /proxy/network/integration/v1/sites/a/devices?offset=4000000000", {}, null, "query.offset is not a 32-bit number"],
["unifi-mcp", "GET /proxy/network/api/s/default/stat/device", {}, null, null]
]"##;

#[test]
fn a_wrong_request_is_refused_for_every_vendor() {
    type Row = (
        String,
        String,
        BTreeMap<String, String>,
        Value,
        Option<String>,
    );
    let rows: Vec<Row> = serde_json::from_str(REQUESTS).unwrap();
    for (server, line, headers, body, expected) in rows {
        let (kind, body) = match body {
            Value::Null => ("", String::new()),
            Value::String(form) => ("application/x-www-form-urlencoded", form),
            json => ("application/json", json.to_string()),
        };
        let (method, uri) = line.split_once(' ').unwrap();
        let mut request = Request::builder().method(method).uri(uri);
        for (name, value) in &headers {
            request = request.header(name, value);
        }
        let request = request.header(CONTENT_TYPE, kind).body(()).unwrap();
        let openapi = format!("{}/../{server}/openapi", env!("CARGO_MANIFEST_DIR"));
        match (
            check_request(&openapi, &request.into_parts().0, body.as_bytes()),
            expected,
        ) {
            (Err(error), Some(part)) => assert!(error.contains(&part), "{line}: {error}"),
            (answer, expected) => assert_eq!(answer.err(), expected, "{line}"),
        }
    }
}
