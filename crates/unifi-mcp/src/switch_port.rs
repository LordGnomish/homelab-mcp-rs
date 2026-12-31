//! Settings of a switch port.
//!
//! A write replaces the settings of all ports of the switch. So all of them are read back and
//! compared, and what is stored decides, not the answer to the write.

use std::sync::Arc;

use mcp_core::args::{opt_bool_or, opt_i64, opt_str, opt_str_list, req_i64, req_str};
use mcp_core::error::McpError;
use mcp_core::project::{project, take_list};
use mcp_core::validate::{validate_id, validate_no_control_chars};
use reqwest::Method;
use serde_json::{json, Value};
use urlencoding::encode;

use crate::client::UniFiClient;
use crate::firewall::{answer_of, known, no_effect, reason, upstream, without_effect};
use crate::tools::{
    list_devices, older_list, pick_device, read_device, site_ref_param, PORT_OVERRIDE_FIELDS,
};

pub async fn update(client: Arc<UniFiClient>, args: Value) -> Result<Value, McpError> {
    let number = req_i64(&args, "port_idx")?;
    let confirmed = opt_bool_or(&args, "confirm_uplink", false)?;
    let reason = reason(&args)?;
    let site = site_ref_param(&client, &args)?;
    let look = async {
        let asked = asked_settings(&client, &site, &args).await?;
        // The devices come last: what somebody else changes after this read is lost with the write.
        let devices = list_devices(&client, &site).await?;
        let device = pick_device(devices.clone(), req_str(&args, "device_name_or_mac")?)?;
        let before = port_settings(&device)?;
        Ok((asked, devices, device, before))
    };
    let (asked, devices, device, before) = look.await.map_err(McpError::before_write)?;

    let mut wanted = before.clone();
    let place = before.iter().position(|port| port["port_idx"] == number);
    let place = place.unwrap_or_else(|| {
        wanted.push(json!({ "port_idx": number }));
        before.len()
    });
    let unchanged = wanted[place].clone();
    for (field, value) in asked.as_object().into_iter().flatten() {
        wanted[place][field] = value.clone();
    }
    if asked.get("tagged_networkconf_ids").is_some() {
        finish_custom(&client, &site, &mut wanted[place])
            .await
            .map_err(McpError::before_write)?;
    }
    let new = &wanted[place];

    let target = format!("{}:port{number}", device["name"].as_str().unwrap_or("?"));
    if let Some(no) = refusal(&device, &devices, new, confirmed) {
        let no = McpError::Forbidden(no);
        client.audit().log(
            "update_switch_port",
            &target,
            "update_port",
            "blocked",
            &json!({ "site_ref": site, "mac": device["mac"], "error": no.to_string() }),
        );
        return Err(no);
    }
    if *new == unchanged {
        return Err(McpError::Validation(format!(
            "nothing to change: port {number} is already as asked, or the call names no setting"
        )));
    }
    let change = json!({
        "site_ref": site,
        "mac": device["mac"],
        "old": before.get(place),
        "new": new,
        "confirm_uplink": confirmed,
        "reason": reason,
    });
    let id = req_str(&device, "_id")?;
    let ticket = client
        .audit()
        .intent("update_switch_port", &target, "update_port", change)
        .await?;
    let res = replace(&client, &site, id, &before, &wanted).await;
    ticket.done(&res, Value::Null).await;
    let mut stored = res?.into_iter();
    let port = stored.find(|port| port["port_idx"] == number);
    Ok(json!({
        "device": device["name"],
        "mac": device["mac"],
        "port": project(port.unwrap_or_default(), PORT_OVERRIDE_FIELDS),
    }))
}

/// The settings that the call names, with the names of the gateway.
async fn asked_settings(client: &UniFiClient, site: &str, args: &Value) -> Result<Value, McpError> {
    let mut asked = json!({});
    let vlan = opt_i64(args, "native_vlan_id")?;
    let id = opt_str(args, "native_network_id")?;
    if vlan.is_some() || id.is_some() {
        let mut lans = lan_networks(client, site).await?;
        lans.retain(|network| {
            vlan.is_none_or(|vlan| vlan_of(network) == Some(vlan))
                // `list_networks` shows the id that stands here as `external_id`.
                && id.is_none_or(|id| network["_id"] == id || network["external_id"] == id)
        });
        let [lan] = &lans[..] else {
            let named = json!({ "native_vlan_id": vlan, "native_network_id": id });
            return Err(McpError::NotFound(format!(
                "{} LANs fit {named}, it has to be exactly one. list_port_profiles shows them",
                lans.len()
            )));
        };
        asked["native_networkconf_id"] = lan["_id"].clone();
    }
    let tagged = opt_str_list(args, "tagged_network_ids")?;
    let forward = opt_str(args, "forward")?;
    let tagged_mgmt = opt_str(args, "tagged_vlan_mgmt")?;
    if tagged.is_none() && (forward == Some("customize") || tagged_mgmt == Some("custom")) {
        return Err(McpError::Validation(
            "custom and customize need tagged_network_ids".to_string(),
        ));
    }
    if let Some(ids) = tagged {
        if forward.is_some_and(|mode| mode != "customize") {
            return Err(McpError::Validation(
                "tagged_network_ids goes with forward=customize".to_string(),
            ));
        }
        if tagged_mgmt.is_some_and(|mode| mode != "custom") {
            return Err(McpError::Validation(
                "tagged_network_ids goes with tagged_vlan_mgmt=custom".to_string(),
            ));
        }
        asked["tagged_networkconf_ids"] = json!(tagged_ids(client, site, ids).await?);
    }
    if let Some(id) = opt_str(args, "port_profile_id")? {
        let profiles = older_list(client, site, "rest/portconf", "port profiles").await?;
        if !profiles.iter().any(|profile| profile["_id"] == id) {
            return Err(McpError::NotFound(format!(
                "no port profile has the id {id}. list_port_profiles shows them"
            )));
        }
        asked["portconf_id"] = json!(id);
    }
    if let Some(name) = opt_str(args, "port_name")? {
        asked["name"] = json!(validate_no_control_chars(name, "port_name", 128)?);
    }
    for field in ["forward", "poe_mode", "tagged_vlan_mgmt"] {
        if let Some(mode) = opt_str(args, field)? {
            asked[field] = json!(mode);
        }
    }
    Ok(asked)
}

/// The others are internet lines and VPNs.
fn is_lan(network: &Value) -> bool {
    ["corporate", "guest", "vlan-only"].contains(&network["purpose"].as_str().unwrap_or(""))
}

async fn lan_networks(client: &UniFiClient, site: &str) -> Result<Vec<Value>, McpError> {
    let mut lans = older_list(client, site, "rest/networkconf", "networks").await?;
    lans.retain(is_lan);
    Ok(lans)
}

/// Each id names exactly one LAN. `list_networks` shows the id that stands here as `external_id`.
async fn tagged_ids(
    client: &UniFiClient,
    site: &str,
    ids: Vec<String>,
) -> Result<Vec<String>, McpError> {
    if ids.len() > 200 {
        return Err(McpError::Validation(
            "tagged_network_ids has at most 200 entries".to_string(),
        ));
    }
    let lans = lan_networks(client, site).await?;
    let mut tagged = Vec::new();
    for id in ids {
        let id = validate_id(&id, "tagged_network_ids")?;
        let found: Vec<&Value> = lans
            .iter()
            .filter(|network| network["_id"] == id || network["external_id"] == id)
            .collect();
        let [lan] = found[..] else {
            return Err(McpError::NotFound(format!(
                "{} LANs fit tagged_network_ids {id}, it has to be exactly one. list_networks shows them",
                found.len()
            )));
        };
        let lan_id = lan["_id"]
            .as_str()
            .ok_or_else(|| McpError::Upstream {
                status: 502,
                message: "a LAN has no id".to_string(),
            })?
            .to_string();
        if !tagged.contains(&lan_id) {
            tagged.push(lan_id);
        }
    }
    Ok(tagged)
}

/// `custom` tags every LAN that is not excluded. The native network stays untagged and cannot be
/// excluded. The gateway keeps `excluded_networkconf_ids`; `tagged_networkconf_ids` is the list
/// that go-unifi v1.44.0 of 3 December 2026 names for UniFi Network 10.6.109.
async fn finish_custom(client: &UniFiClient, site: &str, new: &mut Value) -> Result<(), McpError> {
    let tagged: Vec<String> = new["tagged_networkconf_ids"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|id| id.as_str().map(str::to_string))
        .collect();
    let Some(native) = new["native_networkconf_id"].as_str().map(str::to_string) else {
        return Err(McpError::Validation(format!(
            "port {} needs a native network before tagged networks can be set",
            new["port_idx"]
        )));
    };
    if tagged.iter().any(|id| id == &native) {
        return Err(McpError::Validation(
            "the native network stays untagged, leave it out of tagged_network_ids".to_string(),
        ));
    }
    let mut excluded: Vec<String> = lan_networks(client, site)
        .await?
        .into_iter()
        .filter_map(|lan| lan["_id"].as_str().map(str::to_string))
        .filter(|id| id != &native && !tagged.contains(id))
        .collect();
    excluded.sort();
    new["forward"] = json!("customize");
    new["tagged_vlan_mgmt"] = json!("custom");
    new["excluded_networkconf_ids"] = json!(excluded);
    Ok(())
}

/// A LAN without a VLAN of its own counts as VLAN 1, as in the answer of `list_networks`.
fn vlan_of(lan: &Value) -> Option<i64> {
    match lan["vlan_enabled"].as_bool()? {
        true => lan["vlan"]
            .as_i64()
            .or_else(|| lan["vlan"].as_str()?.parse().ok()),
        false => Some(1),
    }
}

/// Why the port must not get these settings. What is not known counts as a no.
fn refusal(device: &Value, devices: &[Value], new: &Value, confirmed: bool) -> Option<String> {
    let number = &new["port_idx"];
    let ports = device["port_table"].as_array().into_iter().flatten();
    let ports: Vec<&Value> = ports.filter(|port| port["port_idx"] == *number).collect();
    let [port] = ports[..] else {
        let count = ports.len();
        return Some(format!(
            "the switch shows {count} ports with the number {number}"
        ));
    };
    // Only the lead of an aggregate says that it is the uplink.
    if let Some(lead) = port["aggregated_by"].as_i64() {
        return Some(format!(
            "port {number} belongs to the aggregate of port {lead}, change port {lead} instead"
        ));
    }
    if port["aggregated_by"] != false || !port["is_uplink"].is_boolean() {
        return Some(format!(
            "the switch does not say whether port {number} is its uplink"
        ));
    }
    if (port["is_uplink"] == true || port["stp_uplink"] == true) && !confirmed {
        return Some(format!(
            "port {number} is the uplink of this switch, that needs confirm_uplink=true"
        ));
    }
    if let Some(no) = hangs(device, devices, new, confirmed) {
        return Some(no);
    }
    // The web page of the gateway stores one or the other, never both.
    let own = [
        "forward",
        "native_networkconf_id",
        "tagged_vlan_mgmt",
        "tagged_networkconf_ids",
        "excluded_networkconf_ids",
    ];
    let has_own = own.iter().any(|field| !new[*field].is_null());
    (has_own && !new["portconf_id"].is_null()).then(|| {
        format!("port {number} would have a port profile and VLAN settings of its own, and it is not known which of them counts. Use the web page of the gateway")
    })
}

/// A switch or an access point on this port, or on a member of its aggregate. The device record
/// lists them in `downlink_table`. What is not known counts as a no.
fn hangs(device: &Value, devices: &[Value], new: &Value, confirmed: bool) -> Option<String> {
    let Some(number) = new["port_idx"].as_i64() else {
        return Some("the switch does not say what hangs on this port".to_string());
    };
    let Some(downlinks) = device["downlink_table"].as_array() else {
        return Some(format!(
            "the switch does not say what hangs on port {number}"
        ));
    };
    let ports = ports_of(device, number);
    for entry in downlinks {
        let Some(port) = entry["port_idx"].as_i64() else {
            return Some(format!(
                "the switch does not say what hangs on port {number}"
            ));
        };
        if !ports.contains(&port) {
            continue;
        }
        let Some(mac) = entry["mac"].as_str().filter(|mac| !mac.is_empty()) else {
            return Some(format!(
                "the switch does not say what hangs on port {number}"
            ));
        };
        let found: Vec<&Value> = devices
            .iter()
            .filter(|other| {
                other["mac"]
                    .as_str()
                    .is_some_and(|other| other.eq_ignore_ascii_case(mac))
            })
            .collect();
        let [other] = found[..] else {
            if found.is_empty() {
                continue;
            }
            return Some(format!(
                "the switch does not say what hangs on port {number}"
            ));
        };
        let kind = match other["type"].as_str() {
            Some("usw") => "switch",
            Some("uap") => "access point",
            Some(_) => continue,
            None => {
                return Some(format!(
                    "the switch does not say what hangs on port {number}"
                ));
            }
        };
        if !confirmed {
            return Some(format!(
                "port {number} has a {kind} on it, that needs confirm_uplink=true"
            ));
        }
    }
    None
}

/// The port itself, and the members of its aggregate when it is the lead.
fn ports_of(device: &Value, number: i64) -> Vec<i64> {
    let mut ports = vec![number];
    let overrides = device["port_overrides"].as_array().into_iter().flatten();
    if let Some(port) = overrides
        .into_iter()
        .find(|port| port["port_idx"] == number)
    {
        for member in port["aggregate_members"].as_array().into_iter().flatten() {
            if let Some(member) = member.as_i64() {
                if !ports.contains(&member) {
                    ports.push(member);
                }
            }
        }
    }
    ports
}

fn port_settings(device: &Value) -> Result<Vec<Value>, McpError> {
    let settings = device["port_overrides"].clone();
    take_list(settings, "", "port settings for this device")
}

/// Writes the settings of all ports and returns what is stored then.
async fn replace(
    client: &UniFiClient,
    site: &str,
    id: &str,
    before: &[Value],
    wanted: &[Value],
) -> Result<Vec<Value>, McpError> {
    let path = format!(
        "/proxy/network/api/s/{}/rest/device/{}",
        encode(site),
        encode(id)
    );
    let body = json!({ "port_overrides": wanted });
    let write = client.local_request(Method::PUT, &path, None, Some(&body));
    let write = match write.await {
        // Refused, or not sent at all.
        Err(no) if no.is_final() => return Err(no),
        write => write,
    };
    let device = read_device(client, site, id).await;
    let stored = device.and_then(|device| port_settings(&device));
    let stored = stored.map_err(|e| {
        upstream(format!(
            "not certain whether the port was changed ({}), it could not be read back ({e}). Read it with list_switch_ports before you repeat the call.",
            answer_of(&write)
        ))
    })?;
    let differs = differences(wanted, &stored);
    if differs.is_empty() {
        return Ok(stored);
    }
    if stored == before {
        let so_far = format!("the port was not changed so far: {}", no_effect(&write));
        return Err(without_effect(&write, so_far));
    }
    Err(known(format!(
        "the settings are stored, but differ from the request: {}. Read them with list_switch_ports, do not repeat the call.",
        differs.join("; ")
    )))
}

/// What was sent and is not there, on every port. Fields that the gateway adds do not count, and an
/// empty value is the same as none. Each value stands behind its name, so the core can hide a secret.
fn differences(sent: &[Value], stored: &[Value]) -> Vec<String> {
    let is_empty = |value: &Value| value.is_null() || value == "" || *value == json!([]);
    let mut differs = Vec::new();
    for port in sent {
        let number = &port["port_idx"];
        let Some(same_port) = stored.iter().find(|other| other["port_idx"] == *number) else {
            differs.push(format!("port {number}: no settings are stored"));
            continue;
        };
        for (field, value) in port.as_object().into_iter().flatten() {
            let now = &same_port[field];
            // The stored form of a custom port is the excluded list, as in the answers of this crate.
            if field == "tagged_networkconf_ids" && is_empty(now) {
                continue;
            }
            if value != now && !(is_empty(value) && is_empty(now)) {
                differs.push(format!(
                    "port {number}: sent {field}={value}, stored {field}={now}"
                ));
            }
        }
    }
    differs
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcp_core::project::hide_secrets_in_text;

    /// No setting of a port is a secret today. The core finds one by the name in front of its value.
    #[test]
    fn a_difference_shows_no_secret() {
        let sent = [json!({ "port_idx": 2, "x_password": "example-hidden" })];
        let text = differences(&sent, &[json!({ "port_idx": 2 })]).join("; ");
        assert!(text.contains("example-hidden"));
        assert!(!hide_secrets_in_text(&text).contains("example-hidden"));
    }
}
