use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use async_trait::async_trait;
use mcp_core::audit::{old_value, turn, AuditLogger};
use mcp_core::error::McpError;
use mcp_core::project::{field_is_secret, names_a_secret, project, secret_values, REDACTED};
use mcp_core::protocol::{ToolAnnotations, ToolDefinition, ToolHandler, ToolRegistry};
use regex::Regex;
use reqwest::Method;
use serde_json::{json, Map, Value};
use tokio::sync::Semaphore;
use urlencoding::encode;

use crate::client::HomeAssistantClient;
use crate::validate::{
    allowed_actions_for_domain, authorize_call_service, collect_entity_ids, hide_logged_secrets,
    sanitize_log_line, validate_domain, validate_entity_id, validate_entity_with_domain,
    validate_iso_timestamp, validate_prefix, validate_service, validate_template,
    ALLOWED_CALL_SERVICE_DOMAINS, INPUT_HELPER_DOMAINS, SENSITIVE_DOMAINS, UNKNOWN_TARGET_FIELDS,
};

/// The names of attributes come from the integrations, so any name passes with a single value.
const STATE_FIELDS: &[&str] = &[
    "entity_id",
    "state",
    "last_changed",
    "last_updated",
    "last_reported",
    "attributes.*",
    "context.{id,parent_id,user_id}",
];

/// True for a text field that is in password mode or named after a secret. A field in an unknown
/// mode counts too.
fn hides_its_text(entity_id: &str, state: &Value) -> bool {
    let (domain, name) = entity_id.split_once('.').unwrap_or_default();
    matches!(domain, "input_text" | "text")
        && (state["attributes"]["mode"] != "text" || names_a_secret(name))
}

/// Home Assistant does not store the mode with a history or a logbook, so ask for the state now.
/// Without an answer the text stays hidden.
async fn text_is_hidden(client: &HomeAssistantClient, entity_id: &str) -> bool {
    if !hides_its_text(entity_id, &Value::Null) {
        return false; // not a text field
    }
    let path = format!("/api/states/{}", encode(entity_id));
    let now = client.request_json(Method::GET, &path, &[], None).await;
    hides_its_text(entity_id, &now.unwrap_or_default())
}

/// That a field has no text is not a secret.
fn has_text(state: &Value) -> bool {
    let has_none = matches!(state.as_str(), Some("" | "unknown" | "unavailable"));
    !has_none && !state.is_null()
}

/// Hides `state` in one state, or in all states of a history.
fn hide_states(value: &mut Value) {
    if let Value::Array(states) = value {
        states.iter_mut().for_each(hide_states);
    } else if let Some(state) = value.get_mut("state").filter(|state| has_text(state)) {
        *state = json!(REDACTED);
    }
}

fn project_ha_state(mut raw: Value) -> Value {
    if hides_its_text(raw["entity_id"].as_str().unwrap_or(""), &raw) {
        hide_states(&mut raw);
    }
    project(raw, STATE_FIELDS)
}

fn project_ha_states(raw: Value) -> Value {
    match raw {
        Value::Array(entities) => entities.into_iter().map(project_ha_state).collect(),
        other => project_ha_state(other),
    }
}

/// What Home Assistant holds as a secret now: tokens in attributes and texts of hidden fields.
/// Shorter texts are left alone, they are part of too many words.
fn secrets_in(states: &Value) -> Vec<&str> {
    let mut secrets = secret_values(states);
    for state in states.as_array().into_iter().flatten() {
        let (id, text) = (state["entity_id"].as_str(), &state["state"]);
        if hides_its_text(id.unwrap_or(""), state) && has_text(text) {
            secrets.extend(text.as_str());
        }
    }
    secrets.retain(|text| text.len() >= 4);
    // The longest first, because one secret can be a part of another.
    secrets.sort_by_key(|text| Reverse(text.len()));
    secrets
}

/// Puts the marker in the place of a secret, also where its signs are quoted or encoded. A PIN
/// inside a longer number, or a word inside a longer word, is something else.
fn hide_value(text: &str, secret: &str) -> String {
    let in_all_forms = |sign: char| {
        let plain = regex::escape(sign.encode_utf8(&mut [0; 4]));
        if sign.is_ascii_alphanumeric() {
            return plain;
        }
        format!(
            r"(?:\\*{plain}|(?:\\u[[:xdigit:]]{{4}})+|(?:%[[:xdigit:]]{{2}})+|&#?[[:alnum:]]+;)"
        )
    };
    let Ok(pattern) = Regex::new(&secret.chars().map(in_all_forms).collect::<String>()) else {
        return text.replace(secret, REDACTED);
    };
    let is_number = secret.chars().all(|c| c.is_ascii_digit());
    let is_word = secret.chars().all(char::is_alphabetic);
    let goes_on = |next: Option<char>| {
        next.is_some_and(|c| is_number && c.is_ascii_digit() || is_word && c.is_alphabetic())
    };
    let (mut hidden, mut done) = (String::new(), 0);
    for found in pattern.find_iter(text) {
        let (before, after) = (&text[..found.start()], &text[found.end()..]);
        if !goes_on(before.chars().next_back()) && !goes_on(after.chars().next()) {
            hidden += &text[done..found.start()];
            hidden += REDACTED;
            done = found.end();
        }
    }
    hidden + &text[done..]
}

/// `{ "turn_on": {...} }` becomes `[{ "service": "turn_on", ... }]`, and its fields the same way. The
/// name of a service is not the name of a field, so the rules for field names do not apply.
fn list_by_name(map: &Value, kind: &str) -> Value {
    let entries = map.as_object().into_iter().flatten();
    entries
        .filter(|(_, entry)| entry.is_object())
        .map(|(name, entry)| {
            let mut entry = entry.clone();
            if let Some(fields) = entry.get("fields") {
                entry["fields"] = list_by_name(fields, "field");
            }
            // The name is a value now, so the core cannot see that these belong to a `password`.
            for text in ["default", "example"] {
                if field_is_secret(name, &entry[text]) {
                    entry[text] = json!(REDACTED);
                }
            }
            entry[kind] = json!(name);
            entry
        })
        .collect()
}

/// Tool count with writes on when `HOME_ASSISTANT_ALLOWED_ACTIONS` is empty:
/// 11 read-only tools plus `call_service` and `set_input_helper`.
pub const TOOL_COUNT: usize = 13;

/// Register Home Assistant MCP tools. `run_script` and `trigger_automation` are
/// listed only when `HOME_ASSISTANT_ALLOWED_ACTIONS` names at least one matching ID.
pub fn register_tools(
    registry: &mut ToolRegistry,
    client: HomeAssistantClient,
    audit: AuditLogger,
) {
    // Read-only tools (11)
    registry.register(GetConfigTool {
        client: client.clone(),
    });
    registry.register(ListStatesTool {
        client: client.clone(),
    });
    registry.register(GetStateTool {
        client: client.clone(),
    });
    registry.register(ListServicesTool {
        client: client.clone(),
    });
    registry.register(GetHistoryTool {
        client: client.clone(),
    });
    registry.register(GetLogbookTool {
        client: client.clone(),
    });
    registry.register(ListCalendarsTool {
        client: client.clone(),
    });
    registry.register(GetCalendarEventsTool {
        client: client.clone(),
    });
    registry.register(RenderTemplateTool {
        client: client.clone(),
    });
    registry.register(CheckConfigTool {
        client: client.clone(),
    });
    registry.register(ListErrorLogSummaryTool {
        client: client.clone(),
    });

    // Validated & audited write tools
    registry.register(CallServiceTool {
        client: client.clone(),
        audit: audit.clone(),
        owner_devices: client.owner_devices().to_vec(),
    });
    let allowed_actions = client.allowed_actions().to_vec();
    if !allowed_actions_for_domain(&allowed_actions, "automation").is_empty() {
        registry.register(TriggerAutomationTool {
            client: client.clone(),
            audit: audit.clone(),
            allowed_actions: allowed_actions.clone(),
        });
    }
    if !allowed_actions_for_domain(&allowed_actions, "script").is_empty() {
        registry.register(RunScriptTool {
            client: client.clone(),
            audit: audit.clone(),
            allowed_actions,
        });
    }
    registry.register(SetInputHelperTool { client, audit });
}

fn require_str<'a>(args: &'a Value, field: &str) -> Result<&'a str, McpError> {
    args.get(field)
        .and_then(|v| v.as_str())
        .ok_or_else(|| McpError::Validation(format!("{field} must be a string")))
}

fn optional_str<'a>(args: &'a Value, field: &str) -> Result<Option<&'a str>, McpError> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(McpError::Validation(format!("{field} must be a string"))),
    }
}

fn optional_bool(args: &Value, field: &str) -> Result<Option<bool>, McpError> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(McpError::Validation(format!("{field} must be a boolean"))),
    }
}

fn optional_i64(args: &Value, field: &str) -> Result<Option<i64>, McpError> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_i64()
            .map(Some)
            .ok_or_else(|| McpError::Validation(format!("{field} must be an integer"))),
    }
}

fn optional_object(args: &Value, field: &str) -> Result<Map<String, Value>, McpError> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(Map::new()),
        Some(Value::Object(map)) => Ok(map.clone()),
        Some(_) => Err(McpError::Validation(format!(
            "{field} must be a JSON object"
        ))),
    }
}

/// What a service can set, next to the state itself. The log has no other attributes, some of them
/// hold links and codes.
const SETTINGS: &[&str] = &[
    "away_mode",
    "brightness",
    "color_mode",
    "color_temp_kelvin",
    "current_activity",
    "current_position",
    "current_tilt_position",
    "direction",
    "effect",
    "fan_mode",
    "fan_speed",
    "group_members",
    "hs_color",
    "humidity",
    "is_volume_muted",
    "mode",
    "operation_mode",
    "oscillating",
    "percentage",
    "preset_mode",
    "repeat",
    "rgb_color",
    "rgbw_color",
    "rgbww_color",
    "shuffle",
    "sound_mode",
    "source",
    "swing_horizontal_mode",
    "swing_mode",
    "target_temp_high",
    "target_temp_low",
    "temperature",
    "volume_level",
    "xy_color",
];

/// The states that a service call is about to change, read a few at a time. One that does not
/// come within five seconds is `unknown`, the others are not.
async fn read_states(client: &HomeAssistantClient, entity_ids: &[String]) -> Vec<Value> {
    let places = Arc::new(Semaphore::new(16));
    let read = |id: &String| {
        let (client, places) = (client.clone(), Arc::clone(&places));
        let path = format!("/api/states/{}", encode(id));
        tokio::spawn(old_value(async move {
            let _place = places.acquire().await.ok()?;
            let now = client.request_json(Method::GET, &path, &[], None).await;
            now.ok().filter(|now| now.get("state").is_some())
        }))
    };
    let reads: Vec<_> = entity_ids.iter().map(read).collect();
    let mut states = Vec::new();
    for read in reads {
        states.push(read.await.unwrap_or_else(|_| json!("unknown")));
    }
    states
}

/// Whether the value of a helper may be a code: an answer would hide it too, or its name or its
/// title is that of a code.
fn may_be_a_code(entity_id: &str, now: &Value) -> bool {
    let (domain, name) = entity_id.split_once('.').unwrap_or_default();
    let is_helper = matches!(
        domain,
        "input_text" | "input_number" | "input_select" | "number" | "select"
    );
    let title = now["attributes"]["friendly_name"].as_str().unwrap_or("");
    let is_named = names_a_secret(name) || names_a_secret(title);
    hides_its_text(entity_id, now) || is_helper && is_named
}

/// The states as the log shows them. Of a code it says that there was one.
fn old_states(entity_ids: &[String], states: &[Value]) -> Value {
    let entities = entity_ids.iter().zip(states).map(|(id, now)| {
        let mut settings = now["attributes"].as_object().cloned().unwrap_or_default();
        settings.retain(|name, _| SETTINGS.contains(&name.as_str()));
        let state = match now.get("state") {
            Some(_) if may_be_a_code(id, now) => json!(REDACTED),
            Some(state) => state.clone(),
            None => json!("unknown"),
        };
        json!({ "entity_id": id, "state": state, "attributes": settings })
    });
    let entities: Vec<Value> = entities.collect();
    if entities.is_empty() {
        return json!("unknown");
    }
    json!(entities)
}

/// The entities that Home Assistant names in its answer. A device that reports its new state
/// after the call is not among them.
fn changed_during_call(answer: &Value) -> Option<Value> {
    let states = answer.as_array()?.iter();
    let changed: BTreeSet<&str> = states.filter_map(|s| s["entity_id"].as_str()).collect();
    Some(json!({ "changed_during_call": changed }))
}

#[allow(clippy::too_many_arguments)]
async fn audited_write(
    client: &HomeAssistantClient,
    audit: &AuditLogger,
    tool: &str,
    target: &str,
    path: &str,
    payload: &Value,
    old: Value,
    new: Value,
    check: impl FnOnce(Value) -> Result<Value, McpError>,
) -> Result<Value, McpError> {
    let action = format!("POST {path}");
    let change = json!({ "object": target, "old": old, "new": new });
    let ticket = audit.intent(tool, target, &action, change).await?;
    let answer = client
        .request_json(Method::POST, path, &[], Some(payload))
        .await;
    let changed = answer.as_ref().ok().and_then(changed_during_call);
    let res = answer.and_then(check);
    ticket.done(&res, changed.unwrap_or_default());
    Ok(json!({
        "status": "ok",
        "tool": tool,
        "target": target,
        "result": project_ha_states(res?),
    }))
}

// =========================================================================
// Read-only tools (11)
// =========================================================================

struct GetConfigTool {
    client: HomeAssistantClient,
}

#[async_trait]
impl ToolHandler for GetConfigTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_config".to_string(),
            description: "Get Home Assistant core configuration metadata from /api/config."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, _args: Value) -> Result<Value, McpError> {
        let raw = self
            .client
            .request_json(Method::GET, "/api/config", &[], None)
            .await?;
        Ok(project(
            raw,
            &[
                "location_name",
                "version",
                "time_zone",
                "latitude",
                "longitude",
                "elevation",
                "unit_system.*",
                "language",
                "country",
                "currency",
                "state",
                "safe_mode",
                "recovery_mode",
                "components",
                "whitelist_external_dirs",
                "allowlist_external_dirs",
                "config_dir",
                "config_source",
            ],
        ))
    }
}

struct ListStatesTool {
    client: HomeAssistantClient,
}

#[async_trait]
impl ToolHandler for ListStatesTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_states".to_string(),
            description: "List Home Assistant entity states with optional domain and entity_id prefix filters."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "domain": { "type": "string", "description": "Optional domain filter (e.g. light, sensor, climate)" },
                    "prefix": { "type": "string", "description": "Optional entity_id prefix filter (e.g. light.living_)" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 }
                },
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let domain = optional_str(&args, "domain")?
            .map(validate_domain)
            .transpose()?;
        let prefix = optional_str(&args, "prefix")?
            .map(validate_prefix)
            .transpose()?;
        let limit = match optional_i64(&args, "limit")? {
            Some(v) if (1..=500).contains(&v) => v as usize,
            Some(_) => {
                return Err(McpError::Validation(
                    "limit must be an integer between 1 and 500".to_string(),
                ))
            }
            None => 100,
        };

        let raw = self
            .client
            .request_json(Method::GET, "/api/states", &[], None)
            .await?;
        let all = raw.as_array().cloned().unwrap_or_default();

        let domain_prefix = domain.as_ref().map(|d| format!("{d}."));
        let filtered: Vec<Value> = all
            .into_iter()
            .filter(|item| {
                let Some(eid) = item.get("entity_id").and_then(|v| v.as_str()) else {
                    return false;
                };
                if let Some(ref dp) = domain_prefix {
                    if !eid.starts_with(dp) {
                        return false;
                    }
                }
                if let Some(ref p) = prefix {
                    if !eid.starts_with(p) {
                        return false;
                    }
                }
                true
            })
            .collect();

        let total = filtered.len();
        let states: Vec<Value> = filtered
            .into_iter()
            .take(limit)
            .map(project_ha_state)
            .collect();

        Ok(json!({
            "total": total,
            "returned": states.len(),
            "states": states,
        }))
    }
}

struct GetStateTool {
    client: HomeAssistantClient,
}

#[async_trait]
impl ToolHandler for GetStateTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_state".to_string(),
            description: "Get the current state and attributes of a single Home Assistant entity. An attribute with nested data is only named, render_template can read it."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "entity_id": { "type": "string", "description": "Entity ID such as light.living_room" }
                },
                "required": ["entity_id"],
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let entity_id = validate_entity_id(require_str(&args, "entity_id")?)?;
        let path = format!("/api/states/{}", encode(&entity_id));
        let raw = self
            .client
            .request_json(Method::GET, &path, &[], None)
            .await?;
        Ok(project_ha_state(raw))
    }
}

struct ListServicesTool {
    client: HomeAssistantClient,
}

#[async_trait]
impl ToolHandler for ListServicesTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_services".to_string(),
            description: "List available Home Assistant service domains and their services (optional domain filter)."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "domain": { "type": "string", "description": "Optional domain filter" }
                },
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let domain = optional_str(&args, "domain")?
            .map(validate_domain)
            .transpose()?;

        let raw = self
            .client
            .request_json(Method::GET, "/api/services", &[], None)
            .await?;
        let all = raw.as_array().cloned().unwrap_or_default();

        let filtered: Vec<Value> = match domain {
            Some(d) => all
                .into_iter()
                .filter(|item| item.get("domain").and_then(|v| v.as_str()) == Some(d.as_str()))
                .collect(),
            None => all,
        };

        let services: Vec<Value> = filtered
            .iter()
            .map(|item| {
                let item = json!({
                    "domain": item.get("domain"),
                    "services": list_by_name(&item["services"], "service"),
                });
                project(
                    item,
                    &[
                        "domain",
                        "services.{service,name,description}",
                        "services.{fields,target,response}.**",
                    ],
                )
            })
            .collect();
        Ok(json!({
            "count": services.len(),
            "services": services,
        }))
    }
}

struct GetHistoryTool {
    client: HomeAssistantClient,
}

#[async_trait]
impl ToolHandler for GetHistoryTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_history".to_string(),
            description: "Get historical state changes for an entity over a time period."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "entity_id": { "type": "string", "description": "Entity ID to query history for" },
                    "start_time": { "type": "string", "description": "Optional RFC 3339 start timestamp" },
                    "end_time": { "type": "string", "description": "Optional RFC 3339 end timestamp" },
                    "minimal_response": { "type": "boolean", "default": true },
                    "significant_changes_only": { "type": "boolean", "default": true }
                },
                "required": ["entity_id"],
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let entity_id = validate_entity_id(require_str(&args, "entity_id")?)?;
        let start_time = optional_str(&args, "start_time")?
            .map(|s| validate_iso_timestamp(s, "start_time"))
            .transpose()?;
        let end_time = optional_str(&args, "end_time")?
            .map(|s| validate_iso_timestamp(s, "end_time"))
            .transpose()?;
        let minimal = optional_bool(&args, "minimal_response")?.unwrap_or(true);
        let significant = optional_bool(&args, "significant_changes_only")?.unwrap_or(true);

        let path = match start_time {
            Some(ref ts) => format!("/api/history/period/{}", encode(ts)),
            None => "/api/history/period".to_string(),
        };

        let mut query = vec![("filter_entity_id", entity_id.clone())];
        if let Some(et) = end_time {
            query.push(("end_time", et));
        }
        if minimal {
            query.push(("minimal_response", "1".to_string()));
        }
        if significant {
            query.push(("significant_changes_only", "1".to_string()));
        }

        let mut raw = self
            .client
            .request_json(Method::GET, &path, &query, None)
            .await?;
        if text_is_hidden(&self.client, &entity_id).await {
            hide_states(&mut raw);
        }
        Ok(project(raw, STATE_FIELDS))
    }
}

struct GetLogbookTool {
    client: HomeAssistantClient,
}

#[async_trait]
impl ToolHandler for GetLogbookTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_logbook".to_string(),
            description:
                "Get Home Assistant logbook entries with optional time range and entity filter."
                    .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "start_time": { "type": "string", "description": "Optional RFC 3339 start timestamp" },
                    "end_time": { "type": "string", "description": "Optional RFC 3339 end timestamp" },
                    "entity_id": { "type": "string", "description": "Optional entity_id filter" }
                },
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let start_time = optional_str(&args, "start_time")?
            .map(|s| validate_iso_timestamp(s, "start_time"))
            .transpose()?;
        let end_time = optional_str(&args, "end_time")?
            .map(|s| validate_iso_timestamp(s, "end_time"))
            .transpose()?;
        let entity_id = optional_str(&args, "entity_id")?
            .map(validate_entity_id)
            .transpose()?;

        let path = match start_time {
            Some(ref ts) => format!("/api/logbook/{}", encode(ts)),
            None => "/api/logbook".to_string(),
        };

        let mut query = Vec::new();
        if let Some(et) = end_time {
            query.push(("end_time", et));
        }
        if let Some(eid) = entity_id {
            query.push(("entity", eid));
        }

        let mut raw = self
            .client
            .request_json(Method::GET, &path, &query, None)
            .await?;
        // An entry has the state of its entity, and of the entity that was the reason for it.
        let mut is_hidden = BTreeMap::new();
        for entry in raw.as_array_mut().into_iter().flatten() {
            for (id, state) in [
                ("entity_id", "state"),
                ("context_entity_id", "context_state"),
            ] {
                let Some(id) = entry[id].as_str().map(str::to_string) else {
                    continue;
                };
                if !is_hidden.contains_key(&id) {
                    let hidden = text_is_hidden(&self.client, &id).await;
                    is_hidden.insert(id.clone(), hidden);
                }
                if is_hidden[&id] && has_text(&entry[state]) {
                    entry[state] = json!(REDACTED);
                }
            }
        }
        Ok(project(
            raw,
            &[
                "entity_id",
                "state",
                "when",
                "name",
                "message",
                "domain",
                "source",
                "context_id",
                "context_user_id",
                "context_event_type",
                "context_domain",
                "context_service",
                "context_entity_id",
                "context_entity_id_name",
                "context_name",
                "context_message",
                "context_state",
                "context_source",
            ],
        ))
    }
}

struct ListCalendarsTool {
    client: HomeAssistantClient,
}

#[async_trait]
impl ToolHandler for ListCalendarsTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_calendars".to_string(),
            description: "List all calendar entities configured in Home Assistant.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, _args: Value) -> Result<Value, McpError> {
        let raw = self
            .client
            .request_json(Method::GET, "/api/calendars", &[], None)
            .await?;
        let calendars = project(raw, &["entity_id", "name"]);
        Ok(json!({
            "count": calendars.as_array().map(|a| a.len()).unwrap_or(0),
            "calendars": calendars,
        }))
    }
}

struct GetCalendarEventsTool {
    client: HomeAssistantClient,
}

#[async_trait]
impl ToolHandler for GetCalendarEventsTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_calendar_events".to_string(),
            description: "Get events from a Home Assistant calendar entity within a start/end RFC 3339 window."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "entity_id": { "type": "string", "description": "Calendar entity ID (e.g. calendar.family)" },
                    "start": { "type": "string", "description": "RFC 3339 window start timestamp" },
                    "end": { "type": "string", "description": "RFC 3339 window end timestamp" }
                },
                "required": ["entity_id", "start", "end"],
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let entity_id = validate_entity_with_domain(require_str(&args, "entity_id")?, "calendar")?;
        let start = validate_iso_timestamp(require_str(&args, "start")?, "start")?;
        let end = validate_iso_timestamp(require_str(&args, "end")?, "end")?;
        let path = format!("/api/calendars/{}", encode(&entity_id));
        let query = vec![("start", start), ("end", end)];
        let raw = self
            .client
            .request_json(Method::GET, &path, &query, None)
            .await?;
        let events = project(
            raw,
            &[
                "summary",
                "description",
                "start",
                "end",
                "{start,end}.{date,dateTime}",
                "location",
                "uid",
                "recurrence_id",
                "rrule",
                "calendar",
            ],
        );
        Ok(json!({
            "entity_id": entity_id,
            "count": events.as_array().map(|a| a.len()).unwrap_or(0),
            "events": events,
        }))
    }
}

struct RenderTemplateTool {
    client: HomeAssistantClient,
}

#[async_trait]
impl ToolHandler for RenderTemplateTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "render_template".to_string(),
            description: "Render a read-only Home Assistant Jinja2 template via /api/template."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "template": { "type": "string", "description": "Jinja2 template expression (1..=4096 chars)" }
                },
                "required": ["template"],
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let template = validate_template(require_str(&args, "template")?)?;
        let payload = json!({ "template": template });
        let rendered = self
            .client
            .request_text(Method::POST, "/api/template", Some(&payload))
            .await;
        // The text has no field names, so compare it with what is secret now. An error quotes values.
        let states = self
            .client
            .request_json(Method::GET, "/api/states", &[], None)
            .await?;
        let hide = |mut text: String| {
            for secret in secrets_in(&states) {
                text = hide_value(&text, secret);
            }
            text
        };
        match rendered {
            Ok(text) => Ok(json!({ "rendered": hide(text) })),
            Err(McpError::Upstream { status, message }) => Err(McpError::Upstream {
                status,
                message: hide(message),
            }),
            Err(other) => Err(other),
        }
    }
}

struct CheckConfigTool {
    client: HomeAssistantClient,
}

#[async_trait]
impl ToolHandler for CheckConfigTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "check_config".to_string(),
            description:
                "Validate Home Assistant configuration files via /api/config/core/check_config."
                    .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, _args: Value) -> Result<Value, McpError> {
        let raw = self
            .client
            .request_json(Method::POST, "/api/config/core/check_config", &[], None)
            .await?;
        Ok(project(raw, &["result", "{errors,warnings}.~"]))
    }
}

struct ListErrorLogSummaryTool {
    client: HomeAssistantClient,
}

#[async_trait]
impl ToolHandler for ListErrorLogSummaryTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_error_log_summary".to_string(),
            description: "Fetch Home Assistant /api/error_log and return severity counts plus sanitized tail lines."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "max_lines": { "type": "integer", "minimum": 1, "maximum": 200, "default": 50 }
                },
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let max_lines = match optional_i64(&args, "max_lines")? {
            Some(v) if (1..=200).contains(&v) => v as usize,
            Some(_) => {
                return Err(McpError::Validation(
                    "max_lines must be an integer between 1 and 200".to_string(),
                ))
            }
            None => 50,
        };

        let raw = self
            .client
            .request_text(Method::GET, "/api/error_log", None)
            .await?;

        let all_lines: Vec<&str> = raw.lines().collect();
        let mut critical_count = 0usize;
        let mut error_count = 0usize;
        let mut warning_count = 0usize;

        for line in &all_lines {
            if line.contains(" CRITICAL ") {
                critical_count += 1;
            } else if line.contains(" ERROR ") {
                error_count += 1;
            } else if line.contains(" WARNING ") {
                warning_count += 1;
            }
        }

        // An entry can have several lines and can begin before the tail.
        let start = all_lines.len().saturating_sub(max_lines + 50);
        let entries = hide_logged_secrets(&all_lines[start..].join("\n"));
        let lines: Vec<&str> = entries.lines().collect();
        let tail: Vec<String> = lines[lines.len().saturating_sub(max_lines)..]
            .iter()
            .map(|l| sanitize_log_line(l))
            .collect();

        Ok(json!({
            "total_lines": all_lines.len(),
            "critical_count": critical_count,
            "error_count": error_count,
            "warning_count": warning_count,
            "returned_lines": tail.len(),
            "tail": tail,
        }))
    }
}

// =========================================================================
// Validated & audited write tools (5)
// =========================================================================

struct CallServiceTool {
    client: HomeAssistantClient,
    audit: AuditLogger,
    owner_devices: Vec<String>,
}

#[async_trait]
impl ToolHandler for CallServiceTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "call_service".to_string(),
            description: format!(
                "Call a Home Assistant service (/api/services/<domain>/<service>) on an allow-listed domain ({}). Sensitive domains ({}) require confirm_sensitive=true and the exact entity_id. Notify is allowed only for entity IDs listed in HOME_ASSISTANT_OWNER_DEVICES, which is empty by default.",
                ALLOWED_CALL_SERVICE_DOMAINS.join(", "),
                SENSITIVE_DOMAINS.join(", ")
            ),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "domain": { "type": "string" },
                    "service": { "type": "string" },
                    "entity_id": { "type": "string" },
                    "service_data": { "type": "object" },
                    "confirm_sensitive": { "type": "boolean", "default": false }
                },
                "required": ["domain", "service"],
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::destructive(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let domain = validate_domain(require_str(&args, "domain")?)?;
        let service = validate_service(require_str(&args, "service")?)?;
        let entity_id = optional_str(&args, "entity_id")?
            .map(validate_entity_id)
            .transpose()?;
        let mut service_data = optional_object(&args, "service_data")?;
        let confirm_sensitive = optional_bool(&args, "confirm_sensitive")?.unwrap_or(false);

        if let Err(err) = authorize_call_service(
            &domain,
            &service,
            entity_id.as_deref(),
            &service_data,
            &self.owner_devices,
            confirm_sensitive,
        ) {
            let target = entity_id
                .clone()
                .unwrap_or_else(|| format!("{domain}.{service}"));
            self.audit.log(
                "call_service",
                &target,
                "authorize_call_service",
                "refused",
                &json!({
                    "domain": domain,
                    "service": service,
                    "entity_id": entity_id,
                    "error": err.to_string(),
                }),
            );
            return Err(err);
        }

        if let Some(ref eid) = entity_id {
            service_data.insert("entity_id".to_string(), Value::String(eid.clone()));
        }

        let path = format!("/api/services/{domain}/{service}");
        let target = entity_id
            .clone()
            .unwrap_or_else(|| format!("{domain}.{service}"));
        let entity_ids = collect_entity_ids(None, &service_data)?;
        // They are sorted, so two calls never wait for each other.
        let mut turns = Vec::new();
        for id in &entity_ids {
            turns.push(turn(id).await);
        }
        // A scene, an area or a device stands for entities that are not known here.
        let by_group = |field: &&str| service_data.contains_key(*field);
        let states = if domain == "scene" || UNKNOWN_TARGET_FIELDS.iter().any(by_group) {
            vec![Value::Null; entity_ids.len()]
        } else {
            read_states(&self.client, &entity_ids).await
        };
        let old = old_states(&entity_ids, &states);
        let payload = Value::Object(service_data);
        let mut new = json!({
            "domain": domain,
            "service": service,
            "entity_id": entity_id,
            "confirm_sensitive": confirm_sensitive,
            "service_data": payload,
        });
        let mut named = entity_ids.iter().zip(&states);
        let nameless = entity_ids.is_empty() && domain == "input_text";
        if nameless || named.any(|(id, now)| may_be_a_code(id, now)) {
            for field in ["value", "option", "options"] {
                if let Some(code) = new["service_data"].get_mut(field) {
                    *code = json!(REDACTED);
                }
            }
        }

        audited_write(
            &self.client,
            &self.audit,
            "call_service",
            &target,
            &path,
            &payload,
            old,
            new,
            Ok,
        )
        .await
    }
}

struct TriggerAutomationTool {
    client: HomeAssistantClient,
    audit: AuditLogger,
    allowed_actions: Vec<String>,
}

#[async_trait]
impl ToolHandler for TriggerAutomationTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "trigger_automation".to_string(),
            description: "Trigger a listed Home Assistant automation entity (automation.*). Conditions are respected unless skip_condition=true.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "entity_id": { "type": "string", "description": "Automation entity ID (automation.*)" },
                    "skip_condition": { "type": "boolean", "default": false }
                },
                "required": ["entity_id"],
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::destructive(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let entity_id =
            validate_entity_with_domain(require_str(&args, "entity_id")?, "automation")?;
        if !self.allowed_actions.iter().any(|id| id == &entity_id) {
            let err = McpError::Forbidden(format!(
                "automation '{entity_id}' is not listed in HOME_ASSISTANT_ALLOWED_ACTIONS"
            ));
            self.audit.log(
                "trigger_automation",
                &entity_id,
                "allowed_actions",
                "refused",
                &json!({ "entity_id": entity_id, "error": err.to_string() }),
            );
            return Err(err);
        }
        let skip_condition = optional_bool(&args, "skip_condition")?.unwrap_or(false);
        let payload = json!({
            "entity_id": entity_id,
            "skip_condition": skip_condition,
        });

        audited_write(
            &self.client,
            &self.audit,
            "trigger_automation",
            &entity_id,
            "/api/services/automation/trigger",
            &payload,
            Value::Null,
            payload.clone(),
            Ok,
        )
        .await
    }
}

struct RunScriptTool {
    client: HomeAssistantClient,
    audit: AuditLogger,
    allowed_actions: Vec<String>,
}

#[async_trait]
impl ToolHandler for RunScriptTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "run_script".to_string(),
            description:
                "Execute a listed Home Assistant script entity (script.*) with optional variables."
                    .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "entity_id": { "type": "string", "description": "Script entity ID (script.*)" },
                    "variables": { "type": "object" }
                },
                "required": ["entity_id"],
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::destructive(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let entity_id = validate_entity_with_domain(require_str(&args, "entity_id")?, "script")?;
        if !self.allowed_actions.iter().any(|id| id == &entity_id) {
            let err = McpError::Forbidden(format!(
                "script '{entity_id}' is not listed in HOME_ASSISTANT_ALLOWED_ACTIONS"
            ));
            self.audit.log(
                "run_script",
                &entity_id,
                "allowed_actions",
                "refused",
                &json!({ "entity_id": entity_id, "error": err.to_string() }),
            );
            return Err(err);
        }
        let variables = optional_object(&args, "variables")?;
        let mut payload = Map::new();
        payload.insert("entity_id".to_string(), Value::String(entity_id.clone()));
        if !variables.is_empty() {
            payload.insert("variables".to_string(), Value::Object(variables));
        }
        let payload_val = Value::Object(payload);

        audited_write(
            &self.client,
            &self.audit,
            "run_script",
            &entity_id,
            "/api/services/script/turn_on",
            &payload_val,
            Value::Null,
            payload_val.clone(),
            Ok,
        )
        .await
    }
}

/// Whether a helper is in this state already. Home Assistant shows every state as a text.
fn has_value(state: &Value, value: &Value) -> bool {
    let state = state.as_str().unwrap_or("");
    match value {
        Value::Bool(on) => state == if *on { "on" } else { "off" },
        Value::Number(number) => state.parse().ok() == number.as_f64(),
        other => other == state,
    }
}

struct SetInputHelperTool {
    client: HomeAssistantClient,
    audit: AuditLogger,
}

#[async_trait]
impl ToolHandler for SetInputHelperTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "set_input_helper".to_string(),
            description: format!(
                "Update a Home Assistant input helper entity ({}).",
                INPUT_HELPER_DOMAINS.join(", ")
            ),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "entity_id": { "type": "string", "description": "Input helper entity ID" },
                    "value": { "description": "Boolean for input_boolean, number for input_number, string for input_select/input_text" }
                },
                "required": ["entity_id", "value"],
                "additionalProperties": false
            }),
            annotations: ToolAnnotations::destructive(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let entity_id = validate_entity_id(require_str(&args, "entity_id")?)?;
        let value = args
            .get("value")
            .ok_or_else(|| McpError::Validation("value is required".to_string()))?;

        let domain = entity_id.split('.').next().unwrap_or("");
        let (path, payload) = match domain {
            "input_boolean" => {
                let on = value.as_bool().ok_or_else(|| {
                    McpError::Validation("input_boolean requires a boolean value".to_string())
                })?;
                let svc = if on { "turn_on" } else { "turn_off" };
                (
                    format!("/api/services/input_boolean/{svc}"),
                    json!({ "entity_id": entity_id }),
                )
            }
            "input_number" => {
                let num = value.as_f64().filter(|n| n.is_finite()).ok_or_else(|| {
                    McpError::Validation("input_number requires a finite numeric value".to_string())
                })?;
                (
                    "/api/services/input_number/set_value".to_string(),
                    json!({ "entity_id": entity_id, "value": num }),
                )
            }
            "input_select" => {
                let opt = value
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && s.len() <= 255)
                    .ok_or_else(|| {
                        McpError::Validation(
                            "input_select requires a non-empty string option (<= 255 chars)"
                                .to_string(),
                        )
                    })?;
                (
                    "/api/services/input_select/select_option".to_string(),
                    json!({ "entity_id": entity_id, "option": opt }),
                )
            }
            "input_text" => {
                let txt = value.as_str().filter(|s| s.len() <= 255).ok_or_else(|| {
                    McpError::Validation(
                        "input_text requires a string value (<= 255 chars)".to_string(),
                    )
                })?;
                (
                    "/api/services/input_text/set_value".to_string(),
                    json!({ "entity_id": entity_id, "value": txt }),
                )
            }
            _ => {
                return Err(McpError::Validation(format!(
                    "entity_id domain must be one of: {}",
                    INPUT_HELPER_DOMAINS.join(", ")
                )));
            }
        };

        let _turn = turn(&entity_id).await;
        let entity_ids = [entity_id];
        let states = read_states(&self.client, &entity_ids).await;
        let old = old_states(&entity_ids, &states);
        let mut new = json!({ "entity_id": entity_ids[0], "value": value });
        if may_be_a_code(&entity_ids[0], &states[0]) {
            new["value"] = json!(REDACTED);
        }
        // A helper takes its value at once, so an empty list means that nothing has changed.
        let as_asked = has_value(&states[0]["state"], value);
        let check = |answer: Value| {
            if as_asked || !answer.as_array().is_some_and(Vec::is_empty) {
                return Ok(answer);
            }
            let message = "nothing was changed: there is no such helper, or it does not allow this value, or it has it already";
            Err(McpError::Upstream {
                status: 200,
                message: message.to_string(),
            })
        };

        audited_write(
            &self.client,
            &self.audit,
            "set_input_helper",
            &entity_ids[0],
            &path,
            &payload,
            old,
            new,
            check,
        )
        .await
    }
}
