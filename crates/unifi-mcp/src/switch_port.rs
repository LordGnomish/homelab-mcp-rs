//! Switch port settings. The port that is read back decides, not the answer to the write.

use std::sync::Arc;

use mcp_core::args::{opt_bool_or, opt_i64, opt_str, req_str};
use mcp_core::error::McpError;
use mcp_core::project::{project, take_list};
use mcp_core::validate::{validate_id, validate_no_control_chars};
use reqwest::Method;
use serde_json::{json, Value};
use urlencoding::encode;

use crate::client::UniFiClient;
use crate::tools::{find_device, site_ref_param};

/// Fields of a stored port override that the answer may show.
const STORED_FIELDS: &[&str] = &[
    "port_idx",
    "name",
    "portconf_id",
    "poe_mode",
    "forward",
    "native_networkconf_id",
    "tagged_networkconf_ids",
    "tagged_vlan_mgmt",
    "excluded_networkconf_ids",
    "op_mode",
    "mirror_port_idx",
    "isolation",
    "autoneg",
    "speed",
    "full_duplex",
    "port_security_enabled",
    "port_security_mac_address",
];

/// Networks that are not a LAN VLAN.
const NOT_A_LAN: &[&str] = &["wan", "vpn-client", "vpn-server", "site-vpn"];

pub async fn update(client: Arc<UniFiClient>, args: Value) -> Result<Value, McpError> {
    let target_dev = validate_no_control_chars(
        req_str(&args, "device_name_or_mac")?,
        "device_name_or_mac",
        128,
    )?;
    let port_idx = opt_i64(&args, "port_idx")?
        .ok_or_else(|| McpError::Validation("port_idx is required".to_string()))?;
    if !(1..=64).contains(&port_idx) {
        return Err(McpError::Validation("port_idx must be 1..=64".to_string()));
    }
    let confirm_uplink = opt_bool_or(&args, "confirm_uplink", false)?;
    let reason = validate_no_control_chars(opt_str(&args, "reason")?.unwrap_or(""), "reason", 256)?;
    let sref = site_ref_param(&client, &args)?;
    let s = encode(&sref);

    let devices = read_devices(&client, &s).await?;
    let Some(dev) = find_device(&devices, &target_dev) else {
        return Err(McpError::NotFound(format!(
            "Switch not found: {target_dev}"
        )));
    };
    let dev_id = dev
        .get("_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| McpError::Internal("Switch record missing _id".to_string()))?
        .to_string();

    let port = port_on_switch(dev, port_idx)?;
    let uplink = uplink_status(port)?;
    let target_label = format!("{target_dev}:port{port_idx}");
    if uplink && !confirm_uplink {
        client.audit().log(
            "update_switch_port",
            &target_label,
            "update_port",
            "blocked",
            &json!({ "reason": "uplink port requires confirm_uplink=true" }),
        );
        return Err(McpError::Forbidden(
            "Refused to modify uplink port without confirm_uplink=true".to_string(),
        ));
    }

    // The call below replaces the settings of all ports, so it needs those that are there.
    let overrides = dev["port_overrides"].clone();
    let mut overrides =
        take_list(overrides, "", "port settings").map_err(McpError::before_write)?;

    let old_entry = overrides
        .iter()
        .position(|o| o.get("port_idx").and_then(|i| i.as_i64()) == Some(port_idx))
        .map(|idx| overrides.remove(idx));
    let mut entry = old_entry
        .clone()
        .unwrap_or_else(|| json!({ "port_idx": port_idx }));

    let mut changed = false;
    if let Some(network_id) = native_network(&client, &s, &args).await? {
        entry["native_networkconf_id"] = json!(network_id);
        changed = true;
    }
    if let Some(prof_id) = opt_str(&args, "port_profile_id")? {
        entry["portconf_id"] = json!(validate_id(prof_id, "port_profile_id")?);
        changed = true;
    }
    if let Some(pname) = opt_str(&args, "port_name")? {
        entry["name"] = json!(validate_no_control_chars(pname, "port_name", 128)?);
        changed = true;
    }
    if let Some(tvm) = opt_str(&args, "tagged_vlan_mgmt")? {
        if !matches!(tvm, "allow_all" | "block_all" | "custom") {
            return Err(McpError::Validation("Invalid tagged_vlan_mgmt".to_string()));
        }
        entry["tagged_vlan_mgmt"] = json!(tvm);
        changed = true;
    }
    if let Some(fwd) = opt_str(&args, "forward")? {
        if !matches!(fwd, "native" | "all" | "customize" | "disabled") {
            return Err(McpError::Validation("Invalid forward mode".to_string()));
        }
        entry["forward"] = json!(fwd);
        changed = true;
    }
    if let Some(poe) = opt_str(&args, "poe_mode")? {
        if !matches!(poe, "auto" | "off" | "pasv24" | "passthrough") {
            return Err(McpError::Validation("Invalid poe_mode".to_string()));
        }
        entry["poe_mode"] = json!(poe);
        changed = true;
    }
    if !changed {
        return Err(McpError::Validation(
            "nothing to change: name a native VLAN, a network, a profile, a port name, a tagged VLAN mode, a forward mode or a PoE mode"
                .to_string(),
        ));
    }

    let wanted = entry.clone();
    let change = json!({
        "old": old_entry,
        "new": entry,
        "confirm_uplink": confirm_uplink,
        "reason": reason,
    });
    overrides.push(entry);

    let ticket = client
        .audit()
        .intent("update_switch_port", &target_label, "update_port", change)
        .await?;
    let put_path = format!("/proxy/network/api/s/{s}/rest/device/{}", encode(&dev_id));
    let write = client
        .local_request(
            Method::PUT,
            &put_path,
            None,
            Some(&json!({ "port_overrides": overrides })),
        )
        .await;
    let stored = read_stored_port(&client, &s, &dev_id, port_idx).await;
    let res = match (write, stored) {
        (_, Err(e)) => Err(McpError::Upstream {
            status: 504,
            message: format!(
                "not certain whether port {port_idx} was changed, it could not be read back ({e}). Read it with list_switch_ports before you repeat the call."
            ),
        }),
        (Ok(_), Ok(port)) => compare_stored(&target_dev, &wanted, port.as_ref(), port_idx),
        (Err(_), Ok(Some(port))) if differences(&wanted, &port).is_empty() => {
            Ok(shown(&target_dev, port_idx, &port))
        }
        (Err(e), Ok(_)) => Err(e),
    };
    ticket.done(&res, Value::Null).await;
    res
}

async fn read_devices(client: &UniFiClient, site: &str) -> Result<Vec<Value>, McpError> {
    let devices_res = client
        .local_request(
            Method::GET,
            &format!("/proxy/network/api/s/{site}/stat/device"),
            None,
            None,
        )
        .await?;
    take_list(devices_res, "/data", "devices")
}

fn port_on_switch(dev: &Value, port_idx: i64) -> Result<&Value, McpError> {
    let Some(table) = dev.get("port_table").and_then(Value::as_array) else {
        return Err(McpError::Forbidden(
            "Refused to change a port: the switch did not report its ports".to_string(),
        ));
    };
    table
        .iter()
        .find(|p| p.get("port_idx").and_then(Value::as_i64) == Some(port_idx))
        .ok_or_else(|| McpError::NotFound(format!("Port {port_idx} is not on this switch")))
}

/// Missing uplink data means the port is not known to be safe to change.
fn uplink_status(port: &Value) -> Result<bool, McpError> {
    let is_uplink = port.get("is_uplink").and_then(Value::as_bool);
    let stp_uplink = port.get("stp_uplink").and_then(Value::as_bool);
    match (is_uplink, stp_uplink) {
        (Some(true), _) | (_, Some(true)) => Ok(true),
        (Some(false), _) => Ok(false),
        _ => Err(McpError::Forbidden(
            "Refused to change a port: the uplink status is not known".to_string(),
        )),
    }
}

async fn native_network(
    client: &UniFiClient,
    site: &str,
    args: &Value,
) -> Result<Option<String>, McpError> {
    let vlan_id = opt_i64(args, "native_vlan_id")?;
    let network_id = opt_str(args, "native_network_id")?;
    if vlan_id.is_none() && network_id.is_none() {
        return Ok(None);
    }
    if let Some(vlan_id) = vlan_id {
        if !(1..=4094).contains(&vlan_id) {
            return Err(McpError::Validation(
                "native_vlan_id must be 1..=4094".to_string(),
            ));
        }
    }
    let networks = read_networks(client, site).await?;
    if let Some(vlan_id) = vlan_id {
        let found = network_for_vlan(&networks, vlan_id)?;
        if let Some(network_id) = network_id {
            let network_id = validate_id(network_id, "native_network_id")?;
            if found != network_id {
                return Err(McpError::Validation(format!(
                    "native_vlan_id {vlan_id} is network {found}, not {network_id}"
                )));
            }
        }
        return Ok(Some(found));
    }
    let Some(network_id) = network_id else {
        return Ok(None);
    };
    let network_id = validate_id(network_id, "native_network_id")?;
    if !networks
        .iter()
        .any(|n| network_key(n) == Some(network_id.as_str()))
    {
        return Err(McpError::NotFound(format!(
            "No network with id {network_id}"
        )));
    }
    Ok(Some(network_id))
}

async fn read_networks(client: &UniFiClient, site: &str) -> Result<Vec<Value>, McpError> {
    let answer = client
        .local_request(
            Method::GET,
            &format!("/proxy/network/api/s/{site}/rest/networkconf"),
            None,
            None,
        )
        .await
        .map_err(McpError::before_write)?;
    take_list(answer, "/data", "networks").map_err(McpError::before_write)
}

fn network_for_vlan(networks: &[Value], vlan_id: i64) -> Result<String, McpError> {
    let matches: Vec<&Value> = networks
        .iter()
        .filter(|n| vlan_of(n) == Some(vlan_id))
        .collect();
    match matches.as_slice() {
        [network] => network_key(network)
            .map(str::to_string)
            .ok_or_else(|| McpError::NotFound(format!("No network for VLAN {vlan_id}"))),
        [] => Err(McpError::NotFound(format!("No network for VLAN {vlan_id}"))),
        _ => Err(McpError::Validation(format!(
            "VLAN {vlan_id} matches more than one network"
        ))),
    }
}

fn vlan_of(network: &Value) -> Option<i64> {
    let purpose = network.get("purpose").and_then(Value::as_str).unwrap_or("");
    if NOT_A_LAN.contains(&purpose) {
        return None;
    }
    if let Some(vlan) = parse_vlan(network.get("vlan")) {
        return Some(vlan);
    }
    if network.get("vlan_enabled") == Some(&json!(false)) {
        return Some(1);
    }
    None
}

fn parse_vlan(value: Option<&Value>) -> Option<i64> {
    match value {
        Some(Value::Number(n)) => n.as_i64(),
        Some(Value::String(s)) => s.parse().ok(),
        _ => None,
    }
}

fn network_key(network: &Value) -> Option<&str> {
    network.get("_id").and_then(Value::as_str)
}

async fn read_stored_port(
    client: &UniFiClient,
    site: &str,
    dev_id: &str,
    port_idx: i64,
) -> Result<Option<Value>, McpError> {
    let devices = read_devices(client, site).await?;
    let Some(dev) = devices
        .iter()
        .find(|d| d.get("_id").and_then(Value::as_str) == Some(dev_id))
    else {
        return Err(McpError::NotFound(
            "Switch not found after the change".to_string(),
        ));
    };
    let overrides = take_list(dev["port_overrides"].clone(), "", "port settings")?;
    Ok(overrides
        .into_iter()
        .find(|o| o.get("port_idx").and_then(Value::as_i64) == Some(port_idx)))
}

fn compare_stored(
    device: &str,
    wanted: &Value,
    stored: Option<&Value>,
    port_idx: i64,
) -> Result<Value, McpError> {
    let Some(stored) = stored else {
        return Err(McpError::Upstream {
            status: 200,
            message: format!(
                "port {port_idx} is stored, but differs from the request: the port has no stored settings. Read it with list_switch_ports, do not repeat the call."
            ),
        });
    };
    let differs = differences(wanted, stored);
    if differs.is_empty() {
        return Ok(shown(device, port_idx, stored));
    }
    Err(McpError::Upstream {
        status: 200,
        message: format!(
            "port {port_idx} is stored, but differs from the request: {}. Read it with list_switch_ports, do not repeat the call.",
            differs.join("; ")
        ),
    })
}

fn shown(device: &str, port_idx: i64, stored: &Value) -> Value {
    json!({
        "device": device,
        "port_idx": port_idx,
        "port": project(stored.clone(), STORED_FIELDS),
    })
}

/// Fields that were asked for and are not the same on the stored port.
fn differences(wanted: &Value, stored: &Value) -> Vec<String> {
    let Some(wanted) = wanted.as_object() else {
        return vec!["wanted settings are not an object".to_string()];
    };
    wanted
        .iter()
        .filter(|(key, value)| stored.get(key.as_str()) != Some(*value))
        .map(|(key, value)| {
            let stored_value = stored
                .get(key)
                .map_or("nothing".to_string(), Value::to_string);
            format!("{key}: sent {value}, stored {stored_value}")
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_vlan_id_finds_the_network_or_is_refused() {
        let networks = vec![
            json!({ "_id": "net-lan", "purpose": "corporate", "vlan_enabled": false }),
            json!({ "_id": "net-10", "purpose": "corporate", "vlan": 10, "vlan_enabled": true }),
            json!({ "_id": "net-20", "purpose": "corporate", "vlan": "20", "vlan_enabled": true }),
            json!({ "_id": "net-wan", "purpose": "wan", "vlan": 10 }),
        ];
        assert_eq!(network_for_vlan(&networks, 1).unwrap(), "net-lan");
        assert_eq!(network_for_vlan(&networks, 10).unwrap(), "net-10");
        assert_eq!(network_for_vlan(&networks, 20).unwrap(), "net-20");
        assert!(network_for_vlan(&networks, 30).is_err());
    }

    #[test]
    fn missing_uplink_data_is_not_treated_as_safe() {
        assert!(uplink_status(&json!({ "port_idx": 2 })).is_err());
        assert!(!uplink_status(&json!({ "port_idx": 2, "is_uplink": false })).unwrap());
        assert!(uplink_status(&json!({ "port_idx": 1, "is_uplink": true })).unwrap());
        assert!(uplink_status(&json!({ "port_idx": 1, "stp_uplink": true })).unwrap());
    }

    #[test]
    fn a_stored_port_that_differs_is_reported() {
        let wanted = json!({ "port_idx": 2, "native_networkconf_id": "net-10" });
        let stored = json!({ "port_idx": 2, "native_networkconf_id": "net-old" });
        assert_eq!(differences(&wanted, &stored).len(), 1);
        assert!(differences(&wanted, &wanted).is_empty());
    }
}
