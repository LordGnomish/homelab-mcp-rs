use std::sync::OnceLock;

use mcp_core::error::McpError;
use mcp_core::project::{hide_secrets_in_text, REDACTED};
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
    "scene",
    "select",
    "siren",
    "switch",
    "vacuum",
    "valve",
    "water_heater",
];

/// Allowed domains that also need `confirm_sensitive=true` and a named entity.
/// The confirm stops slips. It is not an approval, because the model fills it in.
/// A scene does without it if its state names its devices and all of them are harmless.
pub const SENSITIVE_DOMAINS: &[&str] = &[
    "alarm_control_panel",
    "cover",
    "lock",
    "scene",
    "siren",
    "valve",
    "water_heater",
];

/// Domains whose members run other actions, so the devices that change cannot
/// be known from the service name alone.
pub const INDIRECT_CALL_DOMAINS: &[&str] = &["automation", "group", "homeassistant", "script"];

pub const INPUT_HELPER_DOMAINS: &[&str] = &[
    "input_boolean",
    "input_number",
    "input_select",
    "input_text",
];

pub const UNKNOWN_TARGET_FIELDS: &[&str] = &["area_id", "device_id", "label_id", "floor_id"];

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

/// Whether `call_service` changes this entity without the confirm.
pub fn is_harmless(entity_id: &str) -> bool {
    let domain = entity_domain(entity_id);
    is_allowed_call_service_domain(domain) && !SENSITIVE_DOMAINS.contains(&domain)
}

pub fn entity_domain(entity_id: &str) -> &str {
    entity_id.split('.').next().unwrap_or("")
}

/// Parse `HOME_ASSISTANT_ALLOWED_ACTIONS`. Empty or unset means no scripts or
/// automations may be started.
pub fn parse_allowed_actions(raw: &str) -> Result<Vec<String>, McpError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    let mut actions = Vec::new();
    for part in trimmed.split(',') {
        let entry = part.trim();
        if entry.is_empty() {
            return Err(McpError::Config(
                "HOME_ASSISTANT_ALLOWED_ACTIONS must be a comma-separated list of script and automation entity IDs"
                    .to_string(),
            ));
        }
        let entity_id = validate_entity_id(entry).map_err(|_| {
            McpError::Config(format!(
                "HOME_ASSISTANT_ALLOWED_ACTIONS entry '{entry}' must be a script.<object_id> or automation.<object_id> entity ID"
            ))
        })?;
        let domain = entity_domain(&entity_id);
        if domain != "script" && domain != "automation" {
            return Err(McpError::Config(format!(
                "HOME_ASSISTANT_ALLOWED_ACTIONS entry '{entity_id}' must belong to the script or automation domain"
            )));
        }
        if !actions.iter().any(|existing| existing == &entity_id) {
            actions.push(entity_id);
        }
    }
    Ok(actions)
}

pub fn allowed_actions_for_domain<'a>(actions: &'a [String], domain: &str) -> Vec<&'a str> {
    let prefix = format!("{domain}.");
    actions
        .iter()
        .filter(|id| id.starts_with(&prefix))
        .map(String::as_str)
        .collect()
}

/// Parse `HOME_ASSISTANT_ALLOWED_ENTITIES`. Empty or unset means that there is no such limit.
pub fn parse_allowed_entities(raw: &str) -> Result<Vec<String>, McpError> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    let parse = |entry: &str| {
        validate_entity_id(entry).map_err(|_| {
            McpError::Config(format!(
                "HOME_ASSISTANT_ALLOWED_ENTITIES entry '{}' must be an entity ID",
                entry.trim()
            ))
        })
    };
    raw.split(',').map(parse).collect()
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

pub fn collect_entity_ids(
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

pub fn collect_entity_id_value(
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

/// True if any text inside the value asks for text to speech.
fn asks_for_speech(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::String(s) => s.trim().to_lowercase().starts_with("media-source://tts"),
        serde_json::Value::Array(items) => items.iter().any(asks_for_speech),
        serde_json::Value::Object(map) => map.values().any(asks_for_speech),
        _ => false,
    }
}

/// Decide whether `call_service` may run. Refusals happen before any upstream call.
pub fn authorize_call_service(
    domain: &str,
    service: &str,
    entity_id: Option<&str>,
    service_data: &serde_json::Map<String, serde_json::Value>,
    owner_devices: &[String],
    confirm_sensitive: bool,
) -> Result<(), McpError> {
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

    if SENSITIVE_DOMAINS.contains(&domain) {
        if !confirm_sensitive && domain != "scene" {
            return Err(McpError::Forbidden(format!(
                "domain '{domain}' is sensitive and requires explicit confirm_sensitive=true"
            )));
        }
        let by_group = UNKNOWN_TARGET_FIELDS
            .iter()
            .any(|field| service_data.contains_key(*field));
        if entity_ids.is_empty() || by_group {
            return Err(McpError::Forbidden(format!(
                "domain '{domain}' requires the exact entity_id"
            )));
        }
    }
    if domain == "scene" && service != "turn_on" {
        return Err(McpError::Forbidden(
            "only scene.turn_on is allowed".to_string(),
        ));
    }
    if service_data.values().any(asks_for_speech) {
        return Err(McpError::Forbidden(
            "call_service refuses spoken text because it reaches a person".to_string(),
        ));
    }

    Ok(())
}

/// Two forms pass. The service itself is a listed device and nothing else names
/// a receiver, or `send_message` names only listed devices.
fn authorize_owner_notify(
    service: &str,
    entity_ids: &[String],
    service_data: &serde_json::Map<String, serde_json::Value>,
    owner_devices: &[String],
) -> Result<(), McpError> {
    let names_receiver = |field: &&str| service_data.contains_key(*field);
    let listed = |id: &String| owner_devices.contains(id);
    let allowed = if ["target", "area_id", "device_id", "label_id", "floor_id"]
        .iter()
        .any(names_receiver)
    {
        false
    } else if service == "send_message" {
        !entity_ids.is_empty() && entity_ids.iter().all(listed)
    } else {
        entity_ids.is_empty() && listed(&format!("notify.{service}"))
    };
    if allowed {
        return Ok(());
    }
    Err(McpError::Forbidden(
        "notify reaches only devices that are listed in HOME_ASSISTANT_OWNER_DEVICES".to_string(),
    ))
}

/// The entities that a scene or a group shows in its state, and none for a single device. `None` if
/// nobody knows them: the state did not come, or a scene does not name its devices.
pub fn members(entity_id: &str, state: &serde_json::Value) -> Option<Vec<String>> {
    let members = match state.pointer("/attributes/entity_id") {
        Some(ids) => {
            let ids = ids.as_array()?.iter();
            ids.map(|id| validate_entity_id(id.as_str()?).ok())
                .collect::<Option<Vec<_>>>()?
        }
        None if state == "unknown" => return None,
        None => Vec::new(),
    };
    let known = entity_domain(entity_id) != "scene" || !members.is_empty();
    known.then_some(members)
}

/// Home Assistant writes these into its log without a name before the secret: a command that failed,
/// the id of a webhook, the new token of a TV, and a text that its field did not take.
fn re_logged_secrets() -> &'static [Regex; 3] {
    static RE: OnceLock<[Regex; 3]> = OnceLock::new();
    RE.get_or_init(|| {
        [
            // Over all its lines, to the return code or to the next entry of the log.
            r"(?s)(components\.(?:shell_command|command_line)[\w.]*\] [^:`\n]*command[^:`\n]*: `?[^\s`]+ ).+?(`, (?:after|return code): |`?$|\n\d{4}-\d\d-\d\d )",
            r#"(components\.webhook\] .*?webhook '?|/api/webhook/|provided a new token )[^\s'"?]+()"#,
            r"(Invalid value: |\bValue ).+( \(length range | for text\.)",
        ]
        .map(|entry| Regex::new(&format!("(?i){entry}")).expect("valid log regex"))
    })
}

/// Hides what only Home Assistant writes. Needs all lines of an entry.
pub fn hide_logged_secrets(log: &str) -> String {
    let mut log = log.to_string();
    for re in re_logged_secrets() {
        let hidden = re.replace_all(&log, format!("${{1}}{REDACTED}${{2}}"));
        log = hidden.into_owned();
    }
    log
}

pub fn sanitize_log_line(line: &str) -> String {
    hide_secrets_in_text(&hide_logged_secrets(line))
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(500)
        .collect()
}
