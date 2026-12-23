use std::sync::OnceLock;

use mcp_core::error::McpError;
use regex::Regex;

/// Device and helper domains that `call_service` may invoke.
///
/// Domains that send text to a person, and domains whose affected devices
/// cannot be known in advance, are omitted. A `confirm_*` argument is not
/// an approval.
pub const ALLOWED_CALL_SERVICE_DOMAINS: &[&str] = &[
    "alarm_control_panel",
    "button",
    "climate",
    "cover",
    "fan",
    "humidifier",
    "input_boolean",
    "input_button",
    "input_datetime",
    "input_number",
    "input_select",
    "input_text",
    "lawn_mower",
    "light",
    "lock",
    "media_player",
    "number",
    "remote",
    "select",
    "siren",
    "switch",
    "vacuum",
    "valve",
    "water_heater",
];

/// Domains whose members run other actions, so the devices that change cannot
/// be known from the service name alone.
pub const INDIRECT_CALL_DOMAINS: &[&str] =
    &["automation", "group", "homeassistant", "scene", "script"];

pub const INPUT_HELPER_DOMAINS: &[&str] = &[
    "input_boolean",
    "input_number",
    "input_select",
    "input_text",
];

const UNKNOWN_TARGET_FIELDS: &[&str] = &["area_id", "device_id", "label_id", "floor_id"];

fn re_identifier() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9_]{1,64}$").expect("valid identifier regex"))
}

fn re_entity_id() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[a-z0-9_]{1,64}\.[a-z0-9_]{1,128}$").expect("valid entity_id regex")
    })
}

fn re_prefix() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9_.-]{1,128}$").expect("valid prefix regex"))
}

fn re_event_type() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9_.-]{1,128}$").expect("valid event_type regex"))
}

pub fn validate_domain(domain: &str) -> Result<String, McpError> {
    let trimmed = domain.trim();
    if !re_identifier().is_match(trimmed) {
        return Err(McpError::Validation(
            "domain must match ^[a-z0-9_]{1,64}$".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_service(service: &str) -> Result<String, McpError> {
    let trimmed = service.trim();
    if !re_identifier().is_match(trimmed) {
        return Err(McpError::Validation(
            "service must match ^[a-z0-9_]{1,64}$".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_entity_id(entity_id: &str) -> Result<String, McpError> {
    let trimmed = entity_id.trim();
    if !re_entity_id().is_match(trimmed) {
        return Err(McpError::Validation(
            "entity_id must match <domain>.<object_id> with lowercase letters, digits, and underscores"
                .to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_entity_with_domain(
    entity_id: &str,
    expected_domain: &str,
) -> Result<String, McpError> {
    let valid = validate_entity_id(entity_id)?;
    let prefix = format!("{expected_domain}.");
    if !valid.starts_with(&prefix) {
        return Err(McpError::Validation(format!(
            "entity_id must belong to domain '{expected_domain}'"
        )));
    }
    Ok(valid)
}

pub fn validate_prefix(prefix: &str) -> Result<String, McpError> {
    let trimmed = prefix.trim();
    if !re_prefix().is_match(trimmed) {
        return Err(McpError::Validation(
            "prefix must match ^[a-z0-9_.-]{1,128}$".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_event_type(event_type: &str) -> Result<String, McpError> {
    let trimmed = event_type.trim();
    if !re_event_type().is_match(trimmed) {
        return Err(McpError::Validation(
            "event_type must match ^[a-z0-9_.-]{1,128}$".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_iso_timestamp(ts: &str, field: &str) -> Result<String, McpError> {
    let trimmed = ts.trim();
    if trimmed.is_empty() {
        return Err(McpError::Validation(format!(
            "{field} must be a non-empty RFC 3339 / ISO-8601 timestamp"
        )));
    }
    mcp_core::validate::rfc3339_to_utc(trimmed).ok_or_else(|| {
        McpError::Validation(format!(
            "{field} must be a valid RFC 3339 / ISO-8601 timestamp with timezone (e.g. 2026-12-21T00:00:00Z)"
        ))
    })?;
    Ok(trimmed.to_string())
}

pub fn validate_template(template: &str) -> Result<String, McpError> {
    let trimmed = template.trim();
    if trimmed.is_empty() || trimmed.len() > 4096 {
        return Err(McpError::Validation(
            "template must be between 1 and 4096 characters".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

pub fn is_allowed_call_service_domain(domain: &str) -> bool {
    ALLOWED_CALL_SERVICE_DOMAINS.contains(&domain)
}

pub fn is_indirect_call_domain(domain: &str) -> bool {
    INDIRECT_CALL_DOMAINS.contains(&domain)
}

pub fn entity_domain(entity_id: &str) -> &str {
    entity_id.split('.').next().unwrap_or("")
}

/// Parse `HOME_ASSISTANT_OWNER_DEVICES`. Empty or unset means no notify targets.
pub fn parse_owner_devices(raw: &str) -> Result<Vec<String>, McpError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    let mut devices = Vec::new();
    for part in trimmed.split(',') {
        let entry = part.trim();
        if entry.is_empty() {
            return Err(McpError::Config(
                "HOME_ASSISTANT_OWNER_DEVICES must be a comma-separated list of notify entity IDs"
                    .to_string(),
            ));
        }
        let entity_id = validate_entity_id(entry).map_err(|_| {
            McpError::Config(format!(
                "HOME_ASSISTANT_OWNER_DEVICES entry '{entry}' must be a notify.<object_id> entity ID"
            ))
        })?;
        if entity_domain(&entity_id) != "notify" {
            return Err(McpError::Config(format!(
                "HOME_ASSISTANT_OWNER_DEVICES entry '{entity_id}' must belong to the notify domain"
            )));
        }
        if !devices.iter().any(|existing| existing == &entity_id) {
            devices.push(entity_id);
        }
    }
    Ok(devices)
}

fn collect_entity_ids(
    entity_id: Option<&str>,
    service_data: &serde_json::Map<String, serde_json::Value>,
) -> Result<Vec<String>, McpError> {
    let mut ids = Vec::new();
    if let Some(eid) = entity_id {
        ids.push(validate_entity_id(eid)?);
    }
    if let Some(value) = service_data.get("entity_id") {
        collect_entity_id_value(value, &mut ids)?;
    }
    ids.sort();
    ids.dedup();
    Ok(ids)
}

fn collect_entity_id_value(
    value: &serde_json::Value,
    ids: &mut Vec<String>,
) -> Result<(), McpError> {
    match value {
        serde_json::Value::Null => Ok(()),
        serde_json::Value::String(s) => {
            ids.push(validate_entity_id(s)?);
            Ok(())
        }
        serde_json::Value::Array(items) => {
            for item in items {
                let Some(s) = item.as_str() else {
                    return Err(McpError::Validation(
                        "entity_id entries must be strings".to_string(),
                    ));
                };
                ids.push(validate_entity_id(s)?);
            }
            Ok(())
        }
        _ => Err(McpError::Validation(
            "entity_id must be a string or an array of strings".to_string(),
        )),
    }
}

fn collect_notify_targets(
    service: &str,
    entity_ids: &[String],
    service_data: &serde_json::Map<String, serde_json::Value>,
) -> Result<Vec<String>, McpError> {
    let mut targets = entity_ids.to_vec();

    if let Some(value) = service_data.get("target") {
        match value {
            serde_json::Value::Null => {}
            serde_json::Value::String(s) => {
                let trimmed = s.trim();
                if trimmed.contains('.') {
                    targets.push(validate_entity_id(trimmed)?);
                } else {
                    targets.push(validate_entity_id(&format!("notify.{trimmed}"))?);
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    let Some(s) = item.as_str() else {
                        return Err(McpError::Validation(
                            "notify target entries must be strings".to_string(),
                        ));
                    };
                    let trimmed = s.trim();
                    if trimmed.contains('.') {
                        targets.push(validate_entity_id(trimmed)?);
                    } else {
                        targets.push(validate_entity_id(&format!("notify.{trimmed}"))?);
                    }
                }
            }
            _ => {
                return Err(McpError::Validation(
                    "notify target must be a string or an array of strings".to_string(),
                ))
            }
        }
    }

    if targets.is_empty()
        && service != "send_message"
        && service != "notify"
        && service != "persistent_notification"
    {
        targets.push(validate_entity_id(&format!("notify.{service}"))?);
    }

    targets.sort();
    targets.dedup();
    Ok(targets)
}

/// Decide whether `call_service` may run. Refusals happen before any upstream call.
pub fn authorize_call_service(
    domain: &str,
    service: &str,
    entity_id: Option<&str>,
    service_data: &serde_json::Map<String, serde_json::Value>,
    owner_devices: &[String],
) -> Result<(), McpError> {
    for field in UNKNOWN_TARGET_FIELDS {
        if service_data.contains_key(*field) {
            return Err(McpError::Forbidden(format!(
                "call_service refuses '{field}' because the affected devices cannot be known"
            )));
        }
    }

    let entity_ids = collect_entity_ids(entity_id, service_data)?;

    for eid in &entity_ids {
        let target_domain = entity_domain(eid);
        if is_indirect_call_domain(target_domain) {
            return Err(McpError::Forbidden(format!(
                "entity '{eid}' can run other actions whose recipients cannot be known"
            )));
        }
    }

    if domain == "notify" {
        return authorize_owner_notify(service, &entity_ids, service_data, owner_devices);
    }

    if is_indirect_call_domain(domain) {
        return Err(McpError::Forbidden(format!(
            "domain '{domain}' can run other actions whose recipients cannot be known"
        )));
    }

    if !is_allowed_call_service_domain(domain) {
        return Err(McpError::Forbidden(format!(
            "domain '{domain}' is not on the call_service allow-list"
        )));
    }

    for eid in &entity_ids {
        let target_domain = entity_domain(eid);
        if target_domain != domain {
            return Err(McpError::Forbidden(format!(
                "entity '{eid}' does not belong to allowed domain '{domain}'"
            )));
        }
        if !is_allowed_call_service_domain(target_domain) {
            return Err(McpError::Forbidden(format!(
                "entity '{eid}' is not on the call_service allow-list"
            )));
        }
    }

    Ok(())
}

fn authorize_owner_notify(
    service: &str,
    entity_ids: &[String],
    service_data: &serde_json::Map<String, serde_json::Value>,
    owner_devices: &[String],
) -> Result<(), McpError> {
    if owner_devices.is_empty() {
        return Err(McpError::Forbidden(
            "notify is refused because HOME_ASSISTANT_OWNER_DEVICES is empty".to_string(),
        ));
    }

    let targets = collect_notify_targets(service, entity_ids, service_data)?;
    if targets.is_empty() {
        return Err(McpError::Forbidden(
            "notify requires a target that is listed in HOME_ASSISTANT_OWNER_DEVICES".to_string(),
        ));
    }

    for target in &targets {
        if entity_domain(target) != "notify" {
            return Err(McpError::Forbidden(format!(
                "notify target '{target}' must be a notify entity"
            )));
        }
        if !owner_devices.iter().any(|allowed| allowed == target) {
            return Err(McpError::Forbidden(format!(
                "notify target '{target}' is not listed in HOME_ASSISTANT_OWNER_DEVICES"
            )));
        }
    }
    Ok(())
}

/// Indirect write tools whose recipients cannot be known in advance.
pub fn refuse_indirect_write(tool: &str) -> McpError {
    McpError::Forbidden(format!(
        "{tool} is refused because the actions it starts can reach a person and the recipients cannot be known"
    ))
}

pub fn sanitize_log_line(line: &str) -> String {
    static SECRET_RE: OnceLock<Regex> = OnceLock::new();
    let re = SECRET_RE.get_or_init(|| {
        Regex::new(
            r"(?i)(bearer\s+[A-Za-z0-9._~+/=-]+|(?:token|password|passwd|secret|api_key|apikey)\s*[:=]\s*[^\s,;]+)",
        )
        .expect("valid secret redaction regex")
    });
    let redacted = re.replace_all(line, "[REDACTED]");
    redacted
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(500)
        .collect()
}
