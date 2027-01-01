//! Settings of a switch port.
//!
//! A write replaces the settings of all ports of the switch. So all of them are read back and
//! compared, and what is stored decides, not the answer to the write.

use std::sync::Arc;

use mcp_core::args::{opt_bool_or, opt_i64, opt_str, opt_str_list, req_i64, req_str};
use mcp_core::error::McpError;
use mcp_core::project::{project, take_list};
use mcp_core::validate::{validate_id, validate_mac, validate_no_control_chars};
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
        let networks = networks(&client, &site, &args).await?;
        let asked = asked_settings(&client, &site, &args, &networks).await?;
        // The devices come last: what somebody else changes after this read is lost with the write.
        let devices = list_devices(&client, &site).await?;
        let device = pick_device(devices.clone(), req_str(&args, "device_name_or_mac")?)?;
        let before = port_settings(&device)?;
        Ok((networks, asked, devices, device, before))
    };
    let (networks, asked, devices, device, before) = look.await.map_err(McpError::before_write)?;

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
        finish_custom(&networks, &mut wanted[place]).map_err(McpError::before_write)?;
    }
    let new = &wanted[place];
    if is_half_custom(&asked, new) {
        return Err(McpError::Validation(format!(
            "port {number} tags chosen networks: name them in tagged_network_ids too, or send forward and tagged_vlan_mgmt together"
        )));
    }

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
    if differences(&wanted[place..=place], &[unchanged]).is_empty() {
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
    let res = match replace(&client, &site, id, &before, &wanted).await {
        Ok(stored) => same_lans(&client, &site, &args, &networks)
            .await
            .map(|()| stored),
        res => res,
    };
    ticket.done(&res, Value::Null).await;
    let mut stored = res?.into_iter();
    let port = stored.find(|port| port["port_idx"] == number);
    Ok(json!({
        "device": device["name"],
        "mac": device["mac"],
        "port": project(port.unwrap_or_default(), PORT_OVERRIDE_FIELDS),
    }))
}

/// The networks of the site, if the call names one. One read serves for all of them.
async fn networks(client: &UniFiClient, site: &str, args: &Value) -> Result<Vec<Value>, McpError> {
    let named = ["native_vlan_id", "native_network_id", "tagged_network_ids"];
    if named.iter().all(|name| args[*name].is_null()) {
        return Ok(Vec::new());
    }
    older_list(client, site, "rest/networkconf", "networks").await
}

/// The settings that the call names, with the names of the gateway.
async fn asked_settings(
    client: &UniFiClient,
    site: &str,
    args: &Value,
    networks: &[Value],
) -> Result<Value, McpError> {
    let mut asked = json!({});
    let vlan = opt_i64(args, "native_vlan_id")?;
    let id = opt_str(args, "native_network_id")?;
    if vlan.is_some() || id.is_some() {
        let named = json!({ "native_vlan_id": vlan, "native_network_id": id });
        let lan = one_lan(networks, &named.to_string(), |lan| {
            vlan.is_none_or(|vlan| vlan_of(lan) == Some(vlan))
                && id.is_none_or(|id| has_id(lan, id))
        });
        asked["native_networkconf_id"] = json!(lan?);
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
        asked["tagged_networkconf_ids"] = json!(tagged_ids(networks, ids)?);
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

fn is_lan(network: &Value) -> bool {
    ["corporate", "guest", "vlan-only"].contains(&network["purpose"].as_str().unwrap_or(""))
}

/// Internet lines and VPNs. A kind that is neither here nor a LAN is not known.
fn is_no_lan(network: &Value) -> bool {
    let others = ["remote-user-vpn", "site-vpn", "vpn-client", "wan"];
    others.contains(&network["purpose"].as_str().unwrap_or(""))
}

/// `list_networks` shows the id that stands here as `external_id`.
fn has_id(network: &Value, id: &str) -> bool {
    network["_id"] == id || network["external_id"] == id
}

fn id_of(network: &Value) -> Result<&str, McpError> {
    let id = network["_id"].as_str().filter(|id| !id.is_empty());
    id.ok_or_else(|| upstream("the gateway lists a network without an id".to_string()))
}

/// The id of the one LAN that fits. It has to be known which VLAN it is.
fn one_lan<'a>(
    networks: &'a [Value],
    named: &str,
    fits: impl Fn(&Value) -> bool,
) -> Result<&'a str, McpError> {
    let lans = networks.iter().filter(|network| is_lan(network));
    let lans: Vec<&Value> = lans
        .filter(|lan| fits(lan) && vlan_of(lan).is_some())
        .collect();
    let [lan] = lans[..] else {
        return Err(McpError::NotFound(format!(
            "{} LANs fit {named}, it has to be exactly one. list_port_profiles shows them",
            lans.len()
        )));
    };
    id_of(lan)
}

/// Each id names exactly one LAN.
fn tagged_ids(networks: &[Value], ids: Vec<String>) -> Result<Vec<&str>, McpError> {
    if ids.len() > 200 {
        return Err(McpError::Validation(
            "tagged_network_ids has at most 200 entries".to_string(),
        ));
    }
    let mut tagged = Vec::new();
    for id in ids {
        let id = validate_id(&id, "tagged_network_ids")?;
        let named = format!("tagged_network_ids {id}");
        let lan = one_lan(networks, &named, |lan| has_id(lan, &id))?;
        if !tagged.contains(&lan) {
            tagged.push(lan);
        }
    }
    Ok(tagged)
}

/// The ids of all LANs. A network of a kind that is not known here counts as a no: nobody could say
/// whether the port tags it.
fn lan_ids(networks: &[Value]) -> Result<Vec<&str>, McpError> {
    let mut ids = Vec::new();
    for network in networks {
        if is_lan(network) {
            ids.push(id_of(network)?);
        } else if !is_no_lan(network) {
            return Err(upstream(
                "the gateway lists a kind of network that is not known here".to_string(),
            ));
        }
    }
    ids.sort_unstable();
    if ids.windows(2).any(|two| two[0] == two[1]) {
        return Err(upstream("the gateway lists a network twice".to_string()));
    }
    Ok(ids)
}

/// The port stores ids, and the networks which of them it does not tag. So what it carries is certain
/// only if every LAN is still the same after the write.
async fn same_lans(
    client: &UniFiClient,
    site: &str,
    args: &Value,
    before: &[Value],
) -> Result<(), McpError> {
    let lans = |all: &[Value]| -> Vec<Value> {
        let lans = all.iter().filter(|network| !is_no_lan(network));
        lans.cloned().collect()
    };
    let now = networks(client, site, args).await;
    if now.is_ok_and(|now| lans(&now) == lans(before)) {
        return Ok(());
    }
    Err(known("the settings are stored, but the networks have changed at the same moment or could not be read again, so it is not certain what the port carries. Look at list_networks and repeat the call.".to_string()))
}

/// `custom` tags every LAN that is not excluded, so all others are named. The native one stays
/// untagged. go-unifi v1.44.0 of 3 December 2026 has both lists, the excluded one decides.
fn finish_custom(networks: &[Value], new: &mut Value) -> Result<(), McpError> {
    let mut excluded = lan_ids(networks)?;
    let native = new["native_networkconf_id"].clone();
    let count = excluded.len();
    excluded.retain(|id| native != *id);
    if excluded.len() == count {
        return Err(McpError::Validation(format!(
            "port {} has no native network that the gateway lists. Name one, it stays untagged",
            new["port_idx"]
        )));
    }
    let tagged = new["tagged_networkconf_ids"].clone();
    let tagged: Vec<&Value> = tagged.as_array().into_iter().flatten().collect();
    if tagged.contains(&&native) {
        return Err(McpError::Validation(
            "the native network stays untagged, leave it out of tagged_network_ids".to_string(),
        ));
    }
    excluded.retain(|id| !tagged.iter().any(|tagged| *tagged == id));
    new["forward"] = json!("customize");
    new["tagged_vlan_mgmt"] = json!("custom");
    new["excluded_networkconf_ids"] = json!(excluded);
    Ok(())
}

/// The lists of a custom port fit its native network and its two modes. With one of these changed and
/// the old lists it would tag what nobody has named, for example the former native network.
fn is_half_custom(asked: &Value, new: &Value) -> bool {
    let fields = ["native_networkconf_id", "forward", "tagged_vlan_mgmt"];
    let is_custom = new["forward"] == "customize" || new["tagged_vlan_mgmt"] == "custom";
    is_custom
        && new["forward"] != "disabled"
        && asked["tagged_networkconf_ids"].is_null()
        && fields.iter().any(|field| !asked[*field].is_null())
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
    // Only the lead of an aggregate says that it is the uplink. Its settings may name a member that the
    // table does not know yet.
    let mut settings = device["port_overrides"].as_array().into_iter().flatten();
    let named = settings.find(|lead| {
        let members = lead["aggregate_members"].as_array();
        let is_member = members.is_some_and(|members| members.contains(number));
        is_member && lead["op_mode"] != "switch" && lead["port_idx"] != *number
    });
    let lead = &port["aggregated_by"];
    let lead = named.map_or(lead, |named| &named["port_idx"]);
    if lead.is_i64() {
        return Some(format!(
            "port {number} belongs to the aggregate of port {lead}, change port {lead} instead"
        ));
    }
    let marks = [&port["is_uplink"], &port["stp_uplink"], &new["stp_uplink"]];
    let is_clear = marks[1..]
        .iter()
        .all(|mark| mark.is_null() || mark.is_boolean());
    if *lead != false || !marks[0].is_boolean() || !is_clear {
        return Some(format!(
            "the switch does not say whether port {number} is its uplink"
        ));
    }
    if marks.iter().any(|mark| **mark == true) && !confirmed {
        return Some(format!(
            "port {number} is the uplink of this switch, that needs confirm_uplink=true"
        ));
    }
    if let Some(no) = hangs(device, devices, number, confirmed) {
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
    let has_own = own.iter().any(|field| !is_empty(&new[*field]));
    (has_own && !new["portconf_id"].is_null()).then(|| {
        format!("port {number} would have a port profile and VLAN settings of its own, and it is not known which of them counts. Use the web page of the gateway")
    })
}

/// Kinds of UniFi devices on which the network starts, as unpoller v5.31.0 names them. Their uplink is
/// the internet. `uci` is a cable modem.
const GATEWAYS: [&str; 6] = ["ugw", "usg", "ucg", "udm", "uxg", "uci"];

/// One spelling for an address, `None` if it is none.
fn mac(value: &Value) -> Option<String> {
    validate_mac(value.as_str()?).ok()
}

/// What a device says about its uplink. One that is switched off names only the last one.
fn uplink_of(device: &Value) -> &Value {
    let now = &device["uplink"];
    let is_off = now["uplink_mac"].is_null() && now["up"] != true;
    match now.is_null() || (now.is_object() && is_off) {
        true => &device["last_uplink"],
        false => now,
    }
}

fn has_port(device: &Value, port: &Value) -> bool {
    let mut table = device["port_table"].as_array().into_iter().flatten();
    port.is_i64() && table.any(|one| one["port_idx"] == *port)
}

/// Whether the switch has this device in its list, on a port that it has.
fn lists(switch: &Value, name: &Option<String>) -> bool {
    let mut entries = switch["downlink_table"].as_array().into_iter().flatten();
    name.is_some()
        && entries.any(|entry| mac(&entry["mac"]) == *name && has_port(switch, &entry["port_idx"]))
}

/// On which device of the list this one hangs: by its own word, or because that one lists it. A port
/// that the other one does not have is no word. Some gateways do not number their ports.
fn parent<'a>(device: &Value, devices: &'a [Value]) -> Option<&'a Value> {
    let (uplink, name) = (uplink_of(device), mac(&device["mac"]));
    let (up, port) = (mac(&uplink["uplink_mac"]), &uplink["uplink_remote_port"]);
    let said = devices
        .iter()
        .find(|one| up.is_some() && mac(&one["mac"]) == up);
    let said = said.filter(|one| {
        let mut table = one["port_table"].as_array().into_iter().flatten();
        port.is_null() || has_port(one, port) || !table.any(|one| one["port_idx"].is_i64())
    });
    said.or_else(|| devices.iter().find(|one| lists(one, &name)))
}

/// The way from a device to where the network starts, itself first. `None` if it is a circle.
fn way_up<'a>(device: &'a Value, devices: &'a [Value]) -> Option<Vec<&'a Value>> {
    let mut way = vec![device];
    while let Some(up) = parent(way[way.len() - 1], devices) {
        if way.iter().any(|one| mac(&one["mac"]) == mac(&up["mac"])) {
            return None;
        }
        way.push(up);
    }
    Some(way)
}

/// Whether another UniFi device hangs on this port, or on a member of its aggregate: the switch lists
/// it in `downlink_table`, or the device names the port as its uplink. Without these lists the answer
/// is no. If they do not fit together, a device may hang here, and that asks for the confirm.
fn hangs(device: &Value, devices: &[Value], number: &Value, confirmed: bool) -> Option<String> {
    let (Some(ports), Some(downlinks), Some(own)) = (
        with_members(device, number),
        device["downlink_table"].as_array(),
        mac(&device["mac"]),
    ) else {
        return Some(format!(
            "the switch does not say what hangs on port {number}"
        ));
    };
    let here = |port: &Value| ports.contains(&port);
    let on_it = |other: &Value| {
        let kind = match other["type"].as_str() {
            Some("usw") => "switch",
            Some("uap") => "access point",
            _ => "UniFi device",
        };
        format!("port {number} has another {kind} on it")
    };
    let maybe = |why: String| format!("{why}, it may be port {number}");
    let mut found = Vec::new();
    for entry in downlinks {
        let mut others = devices.iter();
        let other = others.find(|other| mac(&other["mac"]) == mac(&entry["mac"]));
        if here(&entry["port_idx"]) {
            found.push(on_it(other.unwrap_or(&Value::Null)));
        } else if !has_port(device, &entry["port_idx"]) {
            found.push(maybe(
                "the switch lists a device without its port".to_string(),
            ));
        }
    }
    let mut table = device["port_table"].as_array().into_iter().flatten();
    if table.any(|port| port["aggregated_by"] != false && !has_port(device, &port["aggregated_by"]))
    {
        found.push(maybe(
            "the switch does not say which ports belong together".to_string(),
        ));
    }
    let mut names: Vec<String> = devices.iter().filter_map(|one| mac(&one["mac"])).collect();
    names.sort_unstable();
    if let Some(two) = names.windows(2).find(|two| two[0] == two[1]) {
        found.push(maybe(format!(
            "two UniFi devices have the address {}, and one of them hangs somewhere",
            two[0]
        )));
    }
    // What stands on the way from this switch to the internet does not hang on it.
    let above = way_up(device, devices).unwrap_or_default();
    let is_this = |other: &&Value| mac(&other["mac"]).as_ref() == Some(&own);
    for other in devices.iter().filter(|other| !is_this(other)) {
        let (name, uplink) = (mac(&other["mac"]), uplink_of(other));
        let (up, port) = (mac(&uplink["uplink_mac"]), &uplink["uplink_remote_port"]);
        let who = other.get("name").unwrap_or(&other["mac"]);
        let is_above = above
            .iter()
            .any(|one| name.is_some() && mac(&one["mac"]) == name);
        let is_gateway = GATEWAYS.contains(&other["type"].as_str().unwrap_or(""));
        let is_on_this = up.as_ref() == Some(&own);
        if is_on_this && here(port) {
            found.push(on_it(other));
        } else if is_on_this && !has_port(device, port) && !lists(device, &name) {
            found.push(maybe(format!(
                "the UniFi device {who} hangs on this switch without saying where"
            )));
        } else if !is_above && !is_gateway && way_up(other, devices).is_none_or(|way| way.len() < 2)
        {
            found.push(maybe(format!(
                "nobody says where the UniFi device {who} hangs"
            )));
        }
    }
    let why = found.into_iter().next()?;
    (!confirmed).then(|| format!("{why}, that needs confirm_uplink=true"))
}

/// The port and the members of its aggregate, as its table and its settings name them. `None` if they
/// do not say clearly which ports belong to it.
fn with_members<'a>(device: &'a Value, number: &'a Value) -> Option<Vec<&'a Value>> {
    let mut ports = vec![number];
    for port in device["port_table"].as_array().into_iter().flatten() {
        let lead = &port["aggregated_by"];
        if lead == number {
            ports.push(&port["port_idx"]);
        }
    }
    let mut is_aggregate = false;
    for port in device["port_overrides"].as_array().into_iter().flatten() {
        if port["port_idx"] == *number {
            let mode = port["op_mode"].as_str().unwrap_or("");
            is_aggregate |= ["aggregate", "routed_aggregate"].contains(&mode);
            if !port["aggregate_members"].is_null() {
                ports.extend(port["aggregate_members"].as_array()?);
            }
        }
    }
    let is_clear = ports.iter().all(|port| has_port(device, port));
    let is_alone = ports.iter().all(|port| *port == number);
    (is_clear && !(is_aggregate && is_alone)).then_some(ports)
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

/// The gateway may leave out what is empty.
fn is_empty(value: &Value) -> bool {
    value.is_null() || value == "" || *value == json!([])
}

/// What was sent and is not there, on every port. Fields that the gateway adds do not count, and an
/// empty value is the same as none. Each value stands behind its name, so the core can hide a secret.
fn differences(sent: &[Value], stored: &[Value]) -> Vec<String> {
    let mut differs = Vec::new();
    for port in sent {
        let number = &port["port_idx"];
        let Some(same_port) = stored.iter().find(|other| other["port_idx"] == *number) else {
            differs.push(format!("port {number}: no settings are stored"));
            continue;
        };
        for (field, value) in port.as_object().into_iter().flatten() {
            let now = &same_port[field];
            // The excluded list says the same, and it is compared too.
            let said = !port["excluded_networkconf_ids"].is_null();
            if field == "tagged_networkconf_ids" && is_empty(now) && said {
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
