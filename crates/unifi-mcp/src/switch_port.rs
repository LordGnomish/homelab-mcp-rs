//! Settings of a switch port.
//!
//! A write replaces the settings of all ports of the switch. So all of them are read back and
//! compared, and what is stored decides, not the answer to the write.

use std::sync::Arc;

use mcp_core::args::{opt_bool_or, opt_i64, opt_str, req_i64, req_str};
use mcp_core::error::McpError;
use mcp_core::project::{project, take_list};
use mcp_core::validate::validate_no_control_chars;
use reqwest::Method;
use serde_json::{json, Value};
use urlencoding::encode;

use crate::client::UniFiClient;
use crate::firewall::{answer_of, known, no_effect, reason, upstream, without_effect};
use crate::tools::{older_list, read_device, site_ref_param, PORT_OVERRIDE_FIELDS};

pub async fn update(client: Arc<UniFiClient>, args: Value) -> Result<Value, McpError> {
    let number = req_i64(&args, "port_idx")?;
    let confirmed = opt_bool_or(&args, "confirm_uplink", false)?;
    let reason = reason(&args)?;
    let site = site_ref_param(&client, &args)?;
    let look = async {
        let asked = asked_settings(&client, &site, &args).await?;
        // The switch comes last: what somebody else changes after this read is lost with the write.
        let device = read_device(&client, &site, req_str(&args, "device_name_or_mac")?).await?;
        let before = port_settings(&device)?;
        Ok((asked, device, before))
    };
    let (asked, device, before) = look.await.map_err(McpError::before_write)?;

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
    let new = &wanted[place];

    let target = format!("{}:port{number}", device["name"].as_str().unwrap_or("?"));
    if let Some(no) = refusal(&device, new, confirmed) {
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
        let mut lans = older_list(client, site, "rest/networkconf", "networks").await?;
        lans.retain(|network| {
            // The others are internet lines and VPNs.
            ["corporate", "guest", "vlan-only"].contains(&network["purpose"].as_str().unwrap_or(""))
                && vlan.is_none_or(|vlan| vlan_of(network) == Some(vlan))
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
fn refusal(device: &Value, new: &Value, confirmed: bool) -> Option<String> {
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
    // The web page of the gateway stores one or the other, never both.
    let own = ["forward", "native_networkconf_id", "tagged_vlan_mgmt"];
    let has_own = own.iter().any(|field| !new[*field].is_null());
    (has_own && !new["portconf_id"].is_null()).then(|| {
        format!("port {number} would have a port profile and VLAN settings of its own, and it is not known which of them counts. Use the web page of the gateway")
    })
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
