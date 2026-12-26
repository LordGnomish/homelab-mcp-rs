use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use mcp_core::audit::{old_value, AuditLogger};
use mcp_core::error::McpError;
use mcp_core::project::{
    field_is_secret, in_a_call, names_a_secret, not_there, project, secret_values, take_list,
    REDACTED,
};
use mcp_core::protocol::{ToolAnnotations, ToolDefinition, ToolHandler, ToolRegistry};
use regex::Regex;
use reqwest::Method;
use serde_json::{json, Map, Value};
use tokio::sync::Semaphore;
use tokio::time::{timeout_at, Instant};
use urlencoding::encode;

use crate::client::HomeAssistantClient;
use crate::validate::{
    allowed_actions_for_domain, authorize_call_service, collect_entity_id_value,
    collect_entity_ids, entity_domain, hide_logged_secrets, is_harmless, members,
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

/// Whether a helper may hold a code, for the answers and for the log: a text field in password mode,
/// or a helper whose id or title names a secret. Without its state nobody knows, so it counts too.
fn may_be_a_code(entity_id: &str, state: &Value) -> bool {
    let (domain, name) = entity_id.split_once('.').unwrap_or_default();
    let about = &state["attributes"];
    let title = about["friendly_name"].as_str().unwrap_or("");
    let in_doubt = match domain {
        "input_text" | "text" => about["mode"] != "text",
        "input_number" | "input_select" | "number" | "select" => !about.is_object(),
        _ => return false,
    };
    in_doubt || names_a_secret(in_a_call(name)) || names_a_secret(in_a_call(title))
}

/// Home Assistant does not store the mode and the title with a history or a logbook, so ask for the
/// state now.
async fn may_be_a_code_now(client: &HomeAssistantClient, entity_id: &str) -> bool {
    if !may_be_a_code(entity_id, &Value::Null) {
        return false; // not a helper
    }
    let path = format!("/api/states/{}", encode(entity_id));
    let now = client.request_json(Method::GET, &path, &[], None).await;
    may_be_a_code(entity_id, &now.unwrap_or_default())
}

/// That a field has no text is not a secret.
fn has_text(state: &Value) -> bool {
    let has_none = matches!(state.as_str(), Some("" | "unknown" | "unavailable"));
    !has_none && !state.is_null()
}

/// Hides the code in one state, or in all states of a history: what is set and what can be set.
fn hide_code(value: &mut Value) {
    if let Value::Array(states) = value {
        return states.iter_mut().for_each(hide_code);
    }
    for place in ["/state", "/attributes/initial", "/attributes/options"] {
        if let Some(code) = value.pointer_mut(place).filter(|code| has_text(code)) {
            *code = json!(REDACTED);
        }
    }
}

fn project_ha_state(mut raw: Value) -> Value {
    if may_be_a_code(raw["entity_id"].as_str().unwrap_or(""), &raw) {
        hide_code(&mut raw);
    }
    project(raw, STATE_FIELDS)
}

fn project_ha_states(raw: Value) -> Value {
    match raw {
        Value::Array(entities) => entities.into_iter().map(project_ha_state).collect(),
        other => project_ha_state(other),
    }
}

/// What Home Assistant holds as a secret now: tokens in attributes and the codes in helpers.
/// Shorter texts are left alone, they are part of too many words.
fn secrets_in(states: &Value) -> Vec<String> {
    let mut secrets: Vec<String> = secret_values(states).into_iter().map(Into::into).collect();
    for state in states.as_array().into_iter().flatten() {
        let (id, text) = (state["entity_id"].as_str(), &state["state"]);
        if may_be_a_code(id.unwrap_or(""), state) && has_text(text) {
            secrets.extend(texts_in(text));
        }
    }
    secrets.retain(|text| text.len() >= 4);
    secrets
}

/// Every single value inside of a value, as a text. Home Assistant shows the number 4711 as
/// `4711.0`.
fn texts_in(value: &Value) -> Vec<String> {
    let text = |text: &str| vec![text.strip_suffix(".0").unwrap_or(text).to_string()];
    match value {
        Value::Object(map) => map.values().flat_map(texts_in).collect(),
        Value::Array(items) => items.iter().flat_map(texts_in).collect(),
        Value::String(value) => text(value),
        other => text(&other.to_string()),
    }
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

/// Hides all secrets in a text. The longest comes first, because one can be a part of another.
fn hide_values(mut text: String, secrets: &[String]) -> String {
    let mut secrets: Vec<&String> = secrets.iter().collect();
    secrets.sort_by_key(|secret| Reverse(secret.len()));
    for secret in secrets {
        text = hide_value(&text, secret);
    }
    text
}

fn hide_in_error(error: McpError, secrets: &[String]) -> McpError {
    match error {
        McpError::Upstream { status, message } => McpError::Upstream {
            status,
            message: hide_values(message, secrets),
        },
        other => other,
    }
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

/// Tool count with writes on when `HOME_ASSISTANT_ALLOWED_ACTIONS` is empty
/// and `HOME_ASSISTANT_TEMPLATES` is off: 10 read-only tools plus `call_service`
/// and `set_input_helper`.
pub const TOOL_COUNT: usize = 12;

/// Register Home Assistant MCP tools. `run_script` and `trigger_automation` are
/// listed only when `HOME_ASSISTANT_ALLOWED_ACTIONS` names at least one matching ID.
/// `render_template` is listed only when `HOME_ASSISTANT_TEMPLATES` is a clear yes.
pub fn register_tools(
    registry: &mut ToolRegistry,
    client: HomeAssistantClient,
    audit: AuditLogger,
) {
    // Read-only tools (10 by default, 11 with templates)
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
    if client.templates_enabled() {
        registry.register(RenderTemplateTool {
            client: client.clone(),
        });
    }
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
const SETTINGS: &str = "away_mode brightness color_mode color_temp_kelvin current_activity \
    current_position current_tilt_position direction effect fan_mode fan_speed group_members \
    hs_color humidity is_volume_muted mode operation_mode options oscillating percentage \
    preset_mode repeat rgb_color rgbw_color rgbww_color shuffle sound_mode source \
    swing_horizontal_mode swing_mode target_temp_high target_temp_low temperature volume_level \
    xy_color";

/// The states that a service call is about to change, read a few at a time. One that does not
/// come within five seconds is `unknown`, and `null` means that there is no such entity.
async fn read_states(client: &HomeAssistantClient, entity_ids: &[String]) -> Vec<Value> {
    let places = Arc::new(Semaphore::new(16));
    let read = |id: &String| {
        let (client, places) = (client.clone(), Arc::clone(&places));
        let path = format!("/api/states/{}", encode(id));
        tokio::spawn(old_value(async move {
            let _place = places.acquire().await.ok()?;
            match client.request_json(Method::GET, &path, &[], None).await {
                Err(McpError::NotFound(_)) => Some(Value::Null),
                now => now.ok().filter(|now| now.get("state").is_some()),
            }
        }))
    };
    let reads: Vec<_> = entity_ids.iter().map(read).collect();
    let mut states = Vec::new();
    for read in reads {
        states.push(read.await.unwrap_or_else(|_| json!("unknown")));
    }
    states
}

/// One entity as the log shows it.
fn logged_state(entity_id: &str, state: &Value) -> Value {
    let mut state = state.clone();
    if may_be_a_code(entity_id, &state) {
        hide_code(&mut state);
    }
    let mut settings = state["attributes"].as_object().cloned().unwrap_or_default();
    settings.retain(|name, _| SETTINGS.split(' ').any(|setting| setting == name));
    let state = state.get("state").unwrap_or(&state);
    json!({ "entity_id": entity_id, "state": state, "attributes": settings })
}

/// The entities that Home Assistant names in its answer, each with its last state. A device that
/// reports its new state after the call is not among them. `hidden` is what the log hides of the
/// call itself.
fn changed_during_call(answer: &Value, hidden: &[String]) -> Option<Value> {
    let codes = [&secrets_in(answer)[..], hidden].concat();
    let mut changed = BTreeMap::new();
    for state in answer.as_array()? {
        if let Some(id) = state["entity_id"].as_str() {
            let mut state = logged_state(id, state);
            // A sensor can show the code of a helper, or the one of this call.
            if let Some(text) = state["state"].as_str() {
                state["state"] = json!(hide_values(text.to_string(), &codes));
            }
            changed.insert(id, state);
        }
    }
    let changed: Vec<Value> = changed.into_values().collect();
    Some(json!({ "changed_during_call": changed }))
}

/// What the log shows of the data of a call, and the texts that it hides. The new value of a helper
/// has an everyday name, so `is_code` says whether it is a code.
fn logged_data(payload: &Value, is_code: bool) -> (Value, Vec<String>) {
    let mut shown = AuditLogger::redact_value(payload);
    for field in ["value", "option", "options"] {
        let value = shown.get_mut(field).filter(|_| is_code);
        if let Some(code) = value.filter(|value| has_text(value)) {
            *code = json!(REDACTED);
        }
    }
    let still_there: BTreeSet<String> = texts_in(&shown).into_iter().collect();
    let mut hidden = texts_in(payload);
    hidden.retain(|text| !still_there.contains(text));
    (shown, hidden)
}

/// An area, a label or a device stands for entities that nobody knows here.
fn by_group(payload: &Value) -> bool {
    let has = |field: &&str| payload.get(*field).is_some();
    UNKNOWN_TARGET_FIELDS.iter().any(has)
}

/// Refuses what is not on the list of the owner: all that a call names, and all that is in a scene
/// or a group, as far as the states tell. A script or an automation counts as itself.
async fn check_list(
    client: &HomeAssistantClient,
    payload: &Value,
    ids: &[String],
    states: &[Value],
    until: Instant,
) -> Result<(), McpError> {
    let no = |why: String| {
        let why = format!("HOME_ASSISTANT_ALLOWED_ENTITIES is set, {why}");
        Err(McpError::Forbidden(why))
    };
    if ids.is_empty() || by_group(payload) {
        return no("so a call has to name its entities".to_string());
    }
    let (mut all, mut states) = (ids.to_vec(), states.to_vec());
    // The other players of a `join`.
    collect_entity_id_value(&payload["group_members"], &mut all)?;
    let mut at = 0;
    while let Some(id) = all.get(at).cloned() {
        if !client.allowed_entities().contains(&id) {
            return no(format!("and {id} is not on it"));
        }
        if at == states.len() {
            let more = timeout_at(until, read_states(client, &all[at..])).await;
            states.extend(more.unwrap_or_default());
        }
        let Some(mut inside) = states.get(at).and_then(|state| members(&id, state)) else {
            return no(format!("and nobody knows what {id} changes"));
        };
        inside.retain(|id| !all.contains(id));
        all.append(&mut inside);
        at += 1;
    }
    Ok(())
}

/// Refuses a call that needs the confirm and does not have it, and says why. A scene and a group
/// count as what is in them, as far as their state tells.
fn check_confirm(ids: &[String], states: &[Value]) -> Result<(), McpError> {
    let mut why = Vec::new();
    for (id, state) in ids.iter().zip(states) {
        // Nobody knows what a script or an automation does.
        let tells = entity_domain(id) == "scene" || is_harmless(id);
        let mut devices = match members(id, state).filter(|_| tells) {
            Some(inside) => inside,
            None if is_harmless(id) => continue,
            None => vec!["any device".to_string()],
        };
        devices.retain(|device| !is_harmless(device));
        why.extend(devices.iter().map(|it| format!("{id} can change {it}")));
    }
    if why.is_empty() {
        return Ok(());
    }
    Err(McpError::Forbidden(format!(
        "{}, this needs confirm_sensitive=true",
        why.join(", ")
    )))
}

/// One service call with its two audit lines. `asked` is the value that a helper has to have in the
/// end, for a tool that sets one.
async fn audited_write(
    client: &HomeAssistantClient,
    audit: &AuditLogger,
    (tool, target): (&str, &str),
    path: &str,
    payload: &Value,
    confirmed: bool,
    asked: Option<&Value>,
) -> Result<Value, McpError> {
    // Everything that is read before the write has these five seconds, because a stop must not wait.
    let until = Instant::now() + Duration::from_secs(5);
    let ids = collect_entity_ids(None, payload.as_object().unwrap_or(&Map::new()))?;
    let states = read_states(client, &ids).await;
    let named = || ids.iter().zip(&states);
    let nameless = ids.is_empty() || by_group(payload);
    let is_code = nameless && may_be_a_code(target, &Value::Null)
        || named().any(|(id, state)| may_be_a_code(id, state));

    let (mut new, hidden) = logged_data(payload, is_code);
    if let Some(Value::Bool(on)) = asked {
        new["value"] = json!(on);
    }
    let mut old: Vec<Value> = named().map(|(id, state)| logged_state(id, state)).collect();
    old.extend(nameless.then(|| json!("unknown")));
    let (action, mut change) = (format!("POST {path}"), json!({ "old": old, "new": new }));
    let checks = async {
        // A message changes nothing, and its receivers have a list of their own.
        if path.starts_with("/api/services/notify/") {
            return Ok(());
        }
        if !client.allowed_entities().is_empty() {
            check_list(client, payload, &ids, &states, until).await?;
        }
        if confirmed {
            return Ok(());
        }
        check_confirm(&ids, &states)
    };
    if let Err(no) = checks.await {
        change["error"] = json!(no.to_string());
        audit.log(tool, target, &action, "refused", &change);
        return Err(no);
    }
    let ticket = audit.intent(tool, target, &action, change).await?;
    let answer = client
        .request_json(Method::POST, path, &[], Some(payload))
        .await;
    let now = answer.as_ref().ok();
    let changed = now.and_then(|now| changed_during_call(now, &hidden));

    // An empty list alone says nothing, because a device can report later. A helper cannot.
    let is_gone = |before: &Value| before.is_null() || before["state"] == "unavailable";
    let is_empty = now == Some(&json!([]));
    let unchanged = match asked {
        _ if !is_empty => false,
        Some(value) => !has_value(&read_states(client, &ids).await[0]["state"], value),
        None => !nameless && states.iter().all(is_gone),
    };
    // Automations and scripts show when they last ran. The answer does not say whether a new run started.
    let last_run = |states: &[Value]| states[0].pointer("/attributes/last_triggered").cloned();
    let not_started = is_empty
        && match tool {
            "trigger_automation" => {
                last_run(&states).is_some()
                    && last_run(&states) == last_run(&read_states(client, &ids).await)
            }
            "run_script" => {
                let after = read_states(client, &ids).await;
                states[0]["state"] == "on"
                    && after[0]["state"] == "on"
                    && last_run(&states).is_some()
                    && last_run(&states) == last_run(&after)
            }
            _ => false,
        };
    let res = match answer.map_err(|e| hide_in_error(e, &hidden)) {
        Ok(_) if not_started => {
            let message = if tool == "run_script" {
                "it did not start again: it is still running from an earlier start"
            } else {
                "it did not start: its own condition is not met, or it is still running"
            };
            Err(McpError::Upstream {
                status: 200,
                message: message.to_string(),
            })
        }
        Ok(_) if unchanged => Err(McpError::Upstream {
            status: 200,
            message:
                "nothing was changed: it is not there, not available, or does not take this value"
                    .to_string(),
        }),
        // The steps before the one that was refused are done. Setting a helper is a single step.
        Err(McpError::Upstream {
            status: 400,
            message,
        }) if asked.is_none() => {
            let message = format!("a step was refused, those before it may be done: {message}");
            Err(McpError::Upstream {
                status: 502,
                message,
            })
        }
        other => other,
    };
    ticket.done(&res, changed.unwrap_or_default()).await;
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

        let starts = [domain.map(|domain| format!("{domain}.")), prefix];
        let is_wanted = |id: &str| starts.iter().flatten().all(|start| id.starts_with(start));
        let (mut total, mut states) = (0, Vec::new());
        self.client
            .each_state(|state| {
                if state["entity_id"].as_str().is_some_and(is_wanted) {
                    total += 1;
                    if states.len() < limit {
                        states.push(project_ha_state(state));
                    }
                }
            })
            .await?;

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
        let services: Vec<Value> = take_list(raw, "", "services")?
            .into_iter()
            .filter(|item| domain.is_none() || item["domain"].as_str() == domain.as_deref())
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
        let count = services.len();
        Ok(Value::from_iter([
            ("count", Value::from(count)),
            ("services", services.into()),
        ]))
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
        if may_be_a_code_now(&self.client, &entity_id).await {
            hide_code(&mut raw);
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
                    let hidden = may_be_a_code_now(&self.client, &id).await;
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
        let calendars = take_list(raw, "", "calendars")?;
        let count = calendars.len();
        let calendars = project(calendars.into(), &["entity_id", "name"]);
        Ok(Value::from_iter([
            ("count", count.into()),
            ("calendars", calendars),
        ]))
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
        let events = take_list(raw, "", "events")?;
        let count = events.len();
        let events = project(
            events.into(),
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
        Ok(Value::from_iter([
            ("entity_id", entity_id.into()),
            ("count", count.into()),
            ("events", events),
        ]))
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
        let rendered = async {
            let answer = self
                .client
                .request_text(Method::POST, "/api/template", Some(&payload));
            answer.await?.text().await
        }
        .await;
        // The text has no field names, so compare it with what is secret now. An error quotes values.
        let mut secrets = Vec::new();
        self.client
            .each_state(|state| secrets.extend(secrets_in(&json!([state]))))
            .await?;
        match rendered {
            Ok(text) => Ok(json!({ "rendered": hide_values(text, &secrets) })),
            Err(e) => Err(hide_in_error(e, &secrets)),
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

        let log = self
            .client
            .request_text(Method::GET, "/api/error_log", None)
            .await?;

        let mut critical_count = 0usize;
        let mut error_count = 0usize;
        let mut warning_count = 0usize;
        let mut total_lines = 0usize;
        let mut is_web_page = false;
        // An entry can have several lines and can begin before the tail.
        let mut tail_lines = VecDeque::new();
        log.lines(|line| {
            is_web_page |= total_lines == 0 && line.starts_with('<');
            total_lines += 1;
            if line.contains(" CRITICAL ") {
                critical_count += 1;
            } else if line.contains(" ERROR ") {
                error_count += 1;
            } else if line.contains(" WARNING ") {
                warning_count += 1;
            }
            tail_lines.push_back(line.to_string());
            if tail_lines.len() > max_lines + 50 {
                tail_lines.pop_front();
            }
        })
        .await?;
        if is_web_page {
            return Err(not_there("log"));
        }

        let entries = hide_logged_secrets(&Vec::from(tail_lines).join("\n"));
        let lines: Vec<&str> = entries.lines().collect();
        let tail: Vec<String> = lines[lines.len().saturating_sub(max_lines)..]
            .iter()
            .map(|l| sanitize_log_line(l))
            .collect();

        Ok(json!({
            "total_lines": total_lines,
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
                "Call a Home Assistant service (/api/services/<domain>/<service>) on an allow-listed domain ({}). Sensitive domains ({}) require confirm_sensitive=true and the exact entity_id. A scene does without the confirm if it names its devices and all of them are harmless. If not, the error says which ones are not. Notify is allowed only for entity IDs listed in HOME_ASSISTANT_OWNER_DEVICES, which is empty by default.",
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
                    "entity_id": collect_entity_ids(entity_id.as_deref(), &service_data).ok(),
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
        let payload = Value::Object(service_data);

        audited_write(
            &self.client,
            &self.audit,
            ("call_service", &target),
            &path,
            &payload,
            confirm_sensitive,
            None,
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
            description: "Trigger a listed Home Assistant automation entity (automation.*). Conditions are respected unless skip_condition=true. It can change any device, so it needs confirm_sensitive=true.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "entity_id": { "type": "string", "description": "Automation entity ID (automation.*)" },
                    "skip_condition": { "type": "boolean", "default": false },
                    "confirm_sensitive": { "type": "boolean", "default": false }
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
        let confirm_sensitive = optional_bool(&args, "confirm_sensitive")?.unwrap_or(false);
        let payload = json!({
            "entity_id": entity_id,
            "skip_condition": skip_condition,
        });

        audited_write(
            &self.client,
            &self.audit,
            ("trigger_automation", &entity_id),
            "/api/services/automation/trigger",
            &payload,
            confirm_sensitive,
            None,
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
                "Execute a listed Home Assistant script entity (script.*) with optional variables. It can change any device, so it needs confirm_sensitive=true."
                    .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "entity_id": { "type": "string", "description": "Script entity ID (script.*)" },
                    "variables": { "type": "object" },
                    "confirm_sensitive": { "type": "boolean", "default": false }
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
        let confirm_sensitive = optional_bool(&args, "confirm_sensitive")?.unwrap_or(false);
        let mut payload = Map::new();
        payload.insert("entity_id".to_string(), Value::String(entity_id.clone()));
        if !variables.is_empty() {
            payload.insert("variables".to_string(), Value::Object(variables));
        }
        let payload_val = Value::Object(payload);

        audited_write(
            &self.client,
            &self.audit,
            ("run_script", &entity_id),
            "/api/services/script/turn_on",
            &payload_val,
            confirm_sensitive,
            None,
        )
        .await
    }
}

/// Whether a helper is in this state already. Home Assistant shows every state as a text.
fn has_value(state: &Value, value: &Value) -> bool {
    match value {
        Value::Bool(on) => state == if *on { "on" } else { "off" },
        Value::Number(number) => {
            let state = state.as_str().and_then(|state| state.parse().ok());
            state.is_some() && state == number.as_f64()
        }
        text => state == text,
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

        // An option goes out without the spaces around it.
        let sent = payload.get("value").or(payload.get("option"));
        audited_write(
            &self.client,
            &self.audit,
            ("set_input_helper", &entity_id),
            &path,
            &payload,
            false,
            sent.or(Some(value)),
        )
        .await
    }
}
