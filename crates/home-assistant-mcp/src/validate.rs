use std::sync::OnceLock;

use mcp_core::error::McpError;
use regex::Regex;

/// Domains that require explicit `confirm_sensitive: true` before `call_service` executes.
pub const SENSITIVE_DOMAINS: &[&str] = &[
    "lock",
    "alarm_control_panel",
    "cover",
    "valve",
    "siren",
    "water_heater",
    "homeassistant",
    "hassio",
    "update",
];

pub const INPUT_HELPER_DOMAINS: &[&str] = &[
    "input_boolean",
    "input_number",
    "input_select",
    "input_text",
];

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

pub fn is_sensitive_domain(domain: &str) -> bool {
    SENSITIVE_DOMAINS.contains(&domain)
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
