use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use mcp_core::args::{opt_bool_or, opt_i64, opt_str, req_str};
use mcp_core::audit::old_value;
use mcp_core::error::McpError;
use mcp_core::project::{project, project_named_list};
use mcp_core::protocol::{ToolAnnotations, ToolDefinition, ToolHandler, ToolRegistry};
use mcp_core::validate::validate_no_control_chars;
use regex::Regex;
use reqwest::Method;
use serde_json::{json, Value};

use crate::client::AdGuardClient;

fn re_domain() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(\*\.)?[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
            .expect("domain regex")
    })
}

pub fn validate_rewrite_domain(raw: &str) -> Result<String, McpError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(McpError::Validation(
            "domain must be 1..=253 characters".to_string(),
        ));
    }
    if !re_domain().is_match(trimmed) {
        return Err(McpError::Validation(
            "domain must be a valid DNS hostname or wildcard (*.example.com)".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_rewrite_answer(raw: &str) -> Result<String, McpError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(McpError::Validation(
            "answer must be 1..=253 characters".to_string(),
        ));
    }
    if trimmed == "A" || trimmed == "AAAA" || trimmed.parse::<IpAddr>().is_ok() {
        return Ok(trimmed.to_string());
    }
    if re_domain().is_match(trimmed) && !trimmed.starts_with("*.") {
        return Ok(trimmed.to_string());
    }
    Err(McpError::Validation(
        "answer must be an IPv4/IPv6 address, valid hostname, 'A', or 'AAAA'".to_string(),
    ))
}

fn req_bool(args: &Value, key: &str) -> Result<bool, McpError> {
    args.get(key)
        .and_then(|v| v.as_bool())
        .ok_or_else(|| McpError::Validation(format!("Missing required boolean '{key}'")))
}

/// Names from AdGuard Home 0.107.77 and later. The older filter stays `response_status`.
const QUERY_REASONS: &[&str] = &[
    "NotFilteredNotFound",
    "NotFilteredWhiteList",
    "NotFilteredError",
    "FilteredBlackList",
    "FilteredSafeBrowsing",
    "FilteredParental",
    "FilteredInvalid",
    "FilteredSafeSearch",
    "FilteredBlockedService",
    "Rewrite",
    "RewriteEtcHosts",
    "RewriteRule",
];

const RESPONSE_STATUSES: &[&str] = &[
    "all",
    "filtered",
    "blocked",
    "blocked_safebrowsing",
    "blocked_parental",
    "whitelisted",
    "rewritten",
    "safe_search",
    "processed",
];

fn query_reasons(args: &Value) -> Result<Option<Vec<String>>, McpError> {
    match args.get("reason") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(one)) => Ok(Some(vec![one.clone()])),
        Some(Value::Array(items)) => {
            if items.is_empty() {
                return Err(McpError::Validation(
                    "reason must name at least one filtering reason".to_string(),
                ));
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let Some(name) = item.as_str() else {
                    return Err(McpError::Validation(
                        "'reason' items must be strings".to_string(),
                    ));
                };
                out.push(name.to_string());
            }
            Ok(Some(out))
        }
        Some(_) => Err(McpError::Validation(
            "'reason' must be a string or a list of strings".to_string(),
        )),
    }
}

fn current_interval(status: &Value) -> Result<i64, McpError> {
    status
        .get("interval")
        .and_then(Value::as_i64)
        .ok_or_else(|| {
            McpError::Internal(
                "the current filter interval is not readable, nothing was sent".into(),
            )
        })
}

// 1. get_status
struct GetStatusTool(Arc<AdGuardClient>);

#[async_trait]
impl ToolHandler for GetStatusTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_status".to_string(),
            description:
                "Fetch AdGuard Home service status, version, DNS addresses, and protection state."
                    .to_string(),
            input_schema: json!({ "type": "object", "properties": {} }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, _args: Value) -> Result<Value, McpError> {
        let raw = self
            .0
            .request(Method::GET, "/control/status", &[], None)
            .await?;
        Ok(project(
            raw,
            &[
                "version",
                "language",
                "dns_addresses",
                "dns_port",
                "http_port",
                "protection_enabled",
                "protection_disabled_duration",
                "start_time",
                "dhcp_available",
                "running",
            ],
        ))
    }
}

/// `{ "example.com": 5 }` becomes `{ "name": "example.com", "value": 5 }` in each top list. The name
/// of a domain or a device is not the name of a field, so the rules for field names do not apply.
fn name_the_top_entries(stats: &mut Value) {
    let lists = stats.as_object_mut().into_iter().flatten();
    for (_, list) in lists.filter(|(name, _)| name.starts_with("top_")) {
        for entry in list.as_array_mut().into_iter().flatten() {
            let pair = entry.as_object().into_iter().flatten();
            if let Some((name, value)) = pair.into_iter().find(|(_, value)| value.is_number()) {
                *entry = json!({ "name": name, "value": value });
            }
        }
    }
}

// 2. get_stats
struct GetStatsTool(Arc<AdGuardClient>);

#[async_trait]
impl ToolHandler for GetStatsTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_stats".to_string(),
            description: "Fetch AdGuard Home DNS statistics (queries, blocked ratio, top domains, avg processing time)."
                .to_string(),
            input_schema: json!({ "type": "object", "properties": {} }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, _args: Value) -> Result<Value, McpError> {
        let mut raw = self
            .0
            .request(Method::GET, "/control/stats", &[], None)
            .await?;
        name_the_top_entries(&mut raw);
        Ok(project(
            raw,
            &[
                "time_units",
                "num_dns_queries",
                "num_blocked_filtering",
                "num_replaced_safebrowsing",
                "num_replaced_safesearch",
                "num_replaced_parental",
                "avg_processing_time",
                "top_queried_domains.{name,value}",
                "top_clients.{name,value}",
                "top_blocked_domains.{name,value}",
                "top_upstreams_responses.{name,value}",
                "top_upstreams_avg_time.{name,value}",
                "dns_queries",
                "blocked_filtering",
                "replaced_safebrowsing",
                "replaced_parental",
            ],
        ))
    }
}

// 3. get_query_log
struct GetQueryLogTool(Arc<AdGuardClient>);

#[async_trait]
impl ToolHandler for GetQueryLogTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_query_log".to_string(),
            description: "Query recent AdGuard Home DNS query log entries. Filter with search, with response_status (AdGuard Home before 0.107.77), or with reason (0.107.77 and later). Use one of those two filters, not both."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "search": { "type": "string" },
                    "response_status": { "type": "string", "enum": ["all", "filtered", "blocked", "blocked_safebrowsing", "blocked_parental", "whitelisted", "rewritten", "safe_search", "processed"] },
                    "reason": {
                        "description": "One filtering reason, or a list of them. Names from AdGuard Home 0.107.77: NotFilteredNotFound, NotFilteredWhiteList, NotFilteredError, FilteredBlackList, FilteredSafeBrowsing, FilteredParental, FilteredInvalid, FilteredSafeSearch, FilteredBlockedService, Rewrite, RewriteEtcHosts, RewriteRule.",
                        "type": ["string", "array"],
                        "items": { "type": "string", "enum": ["NotFilteredNotFound", "NotFilteredWhiteList", "NotFilteredError", "FilteredBlackList", "FilteredSafeBrowsing", "FilteredParental", "FilteredInvalid", "FilteredSafeSearch", "FilteredBlockedService", "Rewrite", "RewriteEtcHosts", "RewriteRule"] }
                    },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 50 },
                    "offset": { "type": "integer", "minimum": 0, "maximum": 100000, "default": 0 }
                }
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let mut query = Vec::new();
        if let Some(s) = opt_str(&args, "search")? {
            let clean = validate_no_control_chars(s.trim(), "search", 128)?;
            if !clean.is_empty() {
                query.push(("search".to_string(), clean));
            }
        }
        let response_status = opt_str(&args, "response_status")?;
        let reasons = query_reasons(&args)?;
        if response_status.is_some() && reasons.is_some() {
            return Err(McpError::Validation(
                "use reason or response_status, not both".to_string(),
            ));
        }
        if let Some(rs) = response_status {
            if !RESPONSE_STATUSES.contains(&rs) {
                return Err(McpError::Validation(
                    "Invalid response_status value".to_string(),
                ));
            }
            query.push(("response_status".to_string(), rs.to_string()));
        }
        if let Some(reasons) = reasons {
            for reason in reasons {
                if !QUERY_REASONS.contains(&reason.as_str()) {
                    return Err(McpError::Validation("Invalid reason value".to_string()));
                }
                query.push(("reason".to_string(), reason));
            }
        }
        let limit = opt_i64(&args, "limit")?.unwrap_or(50);
        if !(1..=500).contains(&limit) {
            return Err(McpError::Validation("limit must be 1..=500".to_string()));
        }
        let offset = opt_i64(&args, "offset")?.unwrap_or(0);
        if !(0..=100_000).contains(&offset) {
            return Err(McpError::Validation(
                "offset must be 0..=100000".to_string(),
            ));
        }
        query.push(("limit".to_string(), limit.to_string()));
        query.push(("offset".to_string(), offset.to_string()));

        let raw = self
            .0
            .request(Method::GET, "/control/querylog", &query, None)
            .await?;
        Ok(project_named_list(
            raw,
            "data",
            &[
                "answer.{type,value,ttl}",
                "original_answer.{type,value,ttl}",
                "answer_dnssec",
                "client",
                "client_id",
                "client_info.{name,disallowed,disallowed_rule}",
                "client_info.whois.{city,country,orgname}",
                "client_proto",
                "elapsedMs",
                "question.{class,name,type,unicode_name}",
                "reason",
                "rules.{filter_list_id,text}",
                "service_name",
                "status",
                "time",
                "cached",
                "upstream",
                "ecs",
            ],
            &["oldest"],
        ))
    }
}

// 4. get_filtering_status
struct GetFilteringStatusTool(Arc<AdGuardClient>);

#[async_trait]
impl ToolHandler for GetFilteringStatusTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_filtering_status".to_string(),
            description:
                "Fetch AdGuard Home filtering configuration, blocklists, and custom user rules."
                    .to_string(),
            input_schema: json!({ "type": "object", "properties": {} }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, _args: Value) -> Result<Value, McpError> {
        let raw = self
            .0
            .request(Method::GET, "/control/filtering/status", &[], None)
            .await?;
        Ok(project(
            raw,
            &[
                "enabled",
                "interval",
                "{filters,whitelist_filters}.{id,name,url,enabled,rules_count,last_updated}",
                "user_rules",
            ],
        ))
    }
}

// 5. list_rewrites
struct ListRewritesTool(Arc<AdGuardClient>);

#[async_trait]
impl ToolHandler for ListRewritesTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_rewrites".to_string(),
            description: "List all configured AdGuard Home DNS rewrite rules.".to_string(),
            input_schema: json!({ "type": "object", "properties": {} }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, _args: Value) -> Result<Value, McpError> {
        let raw = self
            .0
            .request(Method::GET, "/control/rewrite/list", &[], None)
            .await?;
        Ok(project(raw, &["domain", "answer", "enabled"]))
    }
}

// 6. get_blocked_services
struct GetBlockedServicesTool(Arc<AdGuardClient>);

#[async_trait]
impl ToolHandler for GetBlockedServicesTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_blocked_services".to_string(),
            description: "Fetch the list of currently blocked services in AdGuard Home."
                .to_string(),
            input_schema: json!({ "type": "object", "properties": {} }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, _args: Value) -> Result<Value, McpError> {
        let raw = self
            .0
            .request(Method::GET, "/control/blocked_services/get", &[], None)
            .await?;
        Ok(project(
            raw,
            &[
                "ids",
                "schedule.time_zone",
                "schedule.{mon,tue,wed,thu,fri,sat,sun}.{start,end}",
            ],
        ))
    }
}

// 7. add_rewrite (write, control)
struct AddRewriteTool(Arc<AdGuardClient>);

#[async_trait]
impl ToolHandler for AddRewriteTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "add_rewrite".to_string(),
            description:
                "Add a validated DNS rewrite rule (domain -> IP/hostname) in AdGuard Home."
                    .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "domain": { "type": "string" },
                    "answer": { "type": "string" }
                },
                "required": ["domain", "answer"]
            }),
            annotations: ToolAnnotations::control(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let domain = validate_rewrite_domain(req_str(&args, "domain")?)?;
        let answer = validate_rewrite_answer(req_str(&args, "answer")?)?;
        let payload = json!({ "domain": domain, "answer": answer });
        // One domain can have several entries, the new one comes on top.
        let old = old_value(async {
            let list = self
                .0
                .request(Method::GET, "/control/rewrite/list", &[], None)
                .await
                .ok()?;
            let same = |r: &&Value| {
                let there = r["domain"].as_str();
                there.is_some_and(|there| there.eq_ignore_ascii_case(&domain))
            };
            let there: Vec<&Value> = list.as_array()?.iter().filter(same).collect();
            Some(json!((!there.is_empty()).then_some(there)))
        })
        .await;
        let change = json!({ "old": old, "new": payload });
        let ticket = self
            .0
            .audit()
            .intent("add_rewrite", &domain, "post_rewrite_add", change)
            .await?;
        let res = self
            .0
            .request(Method::POST, "/control/rewrite/add", &[], Some(&payload))
            .await;
        ticket.done(&res, Value::Null).await;
        res
    }
}

// 8. delete_rewrite (write, destructive)
struct DeleteRewriteTool(Arc<AdGuardClient>);

#[async_trait]
impl ToolHandler for DeleteRewriteTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "delete_rewrite".to_string(),
            description: "Delete an existing DNS rewrite rule from AdGuard Home.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "domain": { "type": "string" },
                    "answer": { "type": "string" }
                },
                "required": ["domain", "answer"]
            }),
            annotations: ToolAnnotations::destructive(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let domain = validate_rewrite_domain(req_str(&args, "domain")?)?;
        let answer = validate_rewrite_answer(req_str(&args, "answer")?)?;
        let payload = json!({ "domain": domain, "answer": answer });
        // AdGuard Home answers OK also if there is no such rule, then `old` is null.
        let old = old_value(async {
            let list = self
                .0
                .request(Method::GET, "/control/rewrite/list", &[], None)
                .await
                .ok()?;
            let same = |r: &&Value| r["domain"] == domain && r["answer"] == answer;
            Some(json!(list.as_array()?.iter().find(same)))
        })
        .await;
        let change = json!({ "old": old, "new": Value::Null, "args": payload });
        let ticket = self
            .0
            .audit()
            .intent("delete_rewrite", &domain, "post_rewrite_delete", change)
            .await?;
        let res = self
            .0
            .request(Method::POST, "/control/rewrite/delete", &[], Some(&payload))
            .await;
        ticket.done(&res, Value::Null).await;
        res
    }
}

// 9. toggle_protection (write, idempotent)
struct ToggleProtectionTool(Arc<AdGuardClient>);

#[async_trait]
impl ToolHandler for ToggleProtectionTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "toggle_protection".to_string(),
            description: "Enable or disable AdGuard Home global DNS protection (optional pause duration in ms). Switching protection off needs confirm_protection_off=true. The confirm stops slips; it is not an approval by the owner."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "enabled": { "type": "boolean" },
                    "duration_ms": { "type": "integer", "minimum": 0, "maximum": 86400000 },
                    "confirm_protection_off": { "type": "boolean", "default": false, "description": "Must be true to switch protection off. Not an approval by the owner." }
                },
                "required": ["enabled"]
            }),
            annotations: ToolAnnotations::write_idempotent(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let enabled = req_bool(&args, "enabled")?;
        if !enabled && !opt_bool_or(&args, "confirm_protection_off", false)? {
            return Err(McpError::Validation(
                "switching protection off needs confirm_protection_off=true; the confirm is not an approval by the owner".to_string(),
            ));
        }
        let duration_ms = opt_i64(&args, "duration_ms")?.unwrap_or(0);
        if !(0..=86_400_000).contains(&duration_ms) {
            return Err(McpError::Validation(
                "duration_ms must be 0..=86400000".to_string(),
            ));
        }
        let payload = if enabled {
            json!({ "enabled": true })
        } else if duration_ms > 0 {
            json!({ "enabled": false, "duration": duration_ms })
        } else {
            json!({ "enabled": false })
        };

        let old = old_value(async {
            let now = self
                .0
                .request(Method::GET, "/control/status", &[], None)
                .await
                .ok()?;
            Some(json!({
                "enabled": now.get("protection_enabled")?,
                "duration": now.get("protection_disabled_duration"),
            }))
        })
        .await;
        let change = json!({ "old": old, "new": payload });
        let ticket = self
            .0
            .audit()
            .intent("toggle_protection", "global", "post_protection", change)
            .await?;
        let res = self
            .0
            .request(Method::POST, "/control/protection", &[], Some(&payload))
            .await;
        ticket.done(&res, Value::Null).await;
        res
    }
}

// 10. toggle_filtering (write, idempotent)
struct ToggleFilteringTool(Arc<AdGuardClient>);

#[async_trait]
impl ToolHandler for ToggleFilteringTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "toggle_filtering".to_string(),
            description: "Enable or disable AdGuard Home DNS filtering. interval_hours sets the filter update interval. If it is left out, the current interval stays."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "enabled": { "type": "boolean" },
                    "interval_hours": { "type": "integer", "minimum": 1, "maximum": 168, "description": "Hours between filter updates. If it is left out, the current interval stays." }
                },
                "required": ["enabled"]
            }),
            annotations: ToolAnnotations::write_idempotent(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let enabled = req_bool(&args, "enabled")?;
        let given = opt_i64(&args, "interval_hours")?;
        if let Some(interval) = given {
            if !(1..=168).contains(&interval) {
                return Err(McpError::Validation(
                    "interval_hours must be 1..=168".to_string(),
                ));
            }
        }
        // Without a new interval the current one has to be read, or the write would invent one.
        let status = if given.is_none() {
            Some(
                self.0
                    .request(Method::GET, "/control/filtering/status", &[], None)
                    .await?,
            )
        } else {
            None
        };
        let interval = match given {
            Some(interval) => interval,
            None => current_interval(status.as_ref().expect("status read"))?,
        };
        let payload = json!({ "enabled": enabled, "interval": interval });
        let old = if let Some(now) = status {
            json!({ "enabled": now.get("enabled"), "interval": now.get("interval") })
        } else {
            old_value(async {
                let now = self
                    .0
                    .request(Method::GET, "/control/filtering/status", &[], None)
                    .await
                    .ok()?;
                Some(json!({ "enabled": now.get("enabled")?, "interval": now.get("interval") }))
            })
            .await
        };
        let change = json!({ "old": old, "new": payload });
        let ticket = self
            .0
            .audit()
            .intent(
                "toggle_filtering",
                "filtering",
                "post_filtering_config",
                change,
            )
            .await?;
        let res = self
            .0
            .request(
                Method::POST,
                "/control/filtering/config",
                &[],
                Some(&payload),
            )
            .await;
        ticket.done(&res, Value::Null).await;
        res
    }
}

// 11. add_custom_rule (write, control)
/// A new rule goes out with the whole list, so a call must not read the list while another writes it.
static USER_RULES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct AddCustomRuleTool(Arc<AdGuardClient>);

#[async_trait]
impl ToolHandler for AddCustomRuleTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "add_custom_rule".to_string(),
            description:
                "Append a single validated custom filtering rule to AdGuard Home user_rules."
                    .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "rule": { "type": "string", "description": "AdGuard filtering rule, e.g. '||ads.example.com^'" }
                },
                "required": ["rule"]
            }),
            annotations: ToolAnnotations::control(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let rule = validate_no_control_chars(req_str(&args, "rule")?.trim(), "rule", 256)?;
        if rule.is_empty() {
            return Err(McpError::Validation("rule must not be empty".to_string()));
        }

        let _turn = USER_RULES.lock().await;
        let mut status = self
            .0
            .request(Method::GET, "/control/filtering/status", &[], None)
            .await?;
        // The call below replaces the whole list. `null` is an empty one, anything else is unknown.
        let listed = status.get_mut("user_rules").map(Value::take);
        let mut rules = listed
            .and_then(|list| serde_json::from_value::<Option<Vec<String>>>(list).ok())
            .ok_or_else(|| {
                McpError::Internal("the current rules are not readable, nothing was sent".into())
            })?
            .unwrap_or_default();

        let total_before = rules.len();
        let already_present = rules.iter().any(|r| r == &rule);
        if !already_present {
            rules.push(rule.clone());
        }

        let payload = json!({ "rules": rules });
        let change = json!({
            "old": { "already_present": already_present, "total_rules": total_before },
            "new": { "rule": rule, "total_rules": rules.len() },
        });
        let ticket = self
            .0
            .audit()
            .intent("add_custom_rule", &rule, "post_set_rules", change)
            .await?;
        let res = self
            .0
            .request(
                Method::POST,
                "/control/filtering/set_rules",
                &[],
                Some(&payload),
            )
            .await;

        ticket.done(&res, Value::Null).await;
        res.map(|_| {
            json!({
                "ok": true,
                "rule": rule,
                "already_present": already_present,
                "total_rules": rules.len()
            })
        })
    }
}

pub fn register_all(registry: &mut ToolRegistry, client: Arc<AdGuardClient>) {
    registry.register(GetStatusTool(Arc::clone(&client)));
    registry.register(GetStatsTool(Arc::clone(&client)));
    registry.register(GetQueryLogTool(Arc::clone(&client)));
    registry.register(GetFilteringStatusTool(Arc::clone(&client)));
    registry.register(ListRewritesTool(Arc::clone(&client)));
    registry.register(GetBlockedServicesTool(Arc::clone(&client)));
    registry.register(AddRewriteTool(Arc::clone(&client)));
    registry.register(DeleteRewriteTool(Arc::clone(&client)));
    registry.register(ToggleProtectionTool(Arc::clone(&client)));
    registry.register(ToggleFilteringTool(Arc::clone(&client)));
    registry.register(AddCustomRuleTool(client));
}
