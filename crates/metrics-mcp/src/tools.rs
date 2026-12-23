use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use mcp_core::args::{opt_i64, opt_str, req_str};
use mcp_core::error::McpError;
use mcp_core::project::{drop_secret_keys, project, project_each};
use mcp_core::protocol::{ToolAnnotations, ToolDefinition, ToolHandler, ToolRegistry};
use mcp_core::validate::validate_no_control_chars;
use regex::Regex;
use serde_json::{json, Value};

use crate::client::{parse_uptime_kuma_exposition, MetricsClient};

fn project_prom(raw: &Value) -> Value {
    let mut out = project(raw, &["status", "errorType", "error", "warnings"]);
    if let Some(data) = raw.get("data") {
        let mut data_out = project(data, &["resultType"]);
        if let Some(result) = data.get("result") {
            if let Some(obj) = data_out.as_object_mut() {
                obj.insert(
                    "result".to_string(),
                    project_each(result, &["metric", "value", "values"]),
                );
            }
        }
        if let Some(obj) = out.as_object_mut() {
            obj.insert("data".to_string(), data_out);
        }
    }
    drop_secret_keys(&out)
}

fn project_prom_rules(raw: &Value) -> Value {
    let mut out = project(raw, &["status", "errorType", "error", "warnings"]);
    if let Some(data) = raw.get("data") {
        let mut data_out = json!({});
        if let Some(groups) = data.get("groups") {
            let projected: Vec<Value> = groups
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .map(|g| {
                    let mut group = project(
                        g,
                        &[
                            "name",
                            "file",
                            "interval",
                            "limit",
                            "evaluationTime",
                            "lastEvaluation",
                        ],
                    );
                    if let Some(rules) = g.get("rules") {
                        if let Some(obj) = group.as_object_mut() {
                            obj.insert(
                                "rules".to_string(),
                                project_each(
                                    rules,
                                    &[
                                        "name",
                                        "query",
                                        "duration",
                                        "labels",
                                        "annotations",
                                        "alerts",
                                        "health",
                                        "type",
                                        "state",
                                        "lastEvaluation",
                                        "evaluationTime",
                                    ],
                                ),
                            );
                        }
                    }
                    group
                })
                .collect();
            data_out["groups"] = Value::Array(projected);
        }
        if let Some(obj) = out.as_object_mut() {
            obj.insert("data".to_string(), data_out);
        }
    }
    drop_secret_keys(&out)
}

fn project_prom_targets(raw: &Value) -> Value {
    let mut out = project(raw, &["status", "errorType", "error", "warnings"]);
    if let Some(data) = raw.get("data") {
        let mut data_out = json!({});
        for key in ["activeTargets", "droppedTargets"] {
            if let Some(list) = data.get(key) {
                data_out[key] = project_each(
                    list,
                    &[
                        "discoveredLabels",
                        "labels",
                        "scrapePool",
                        "scrapeUrl",
                        "globalUrl",
                        "lastError",
                        "lastScrape",
                        "lastScrapeDuration",
                        "health",
                        "scrapeInterval",
                        "scrapeTimeout",
                    ],
                );
            }
        }
        if let Some(obj) = out.as_object_mut() {
            obj.insert("data".to_string(), data_out);
        }
    }
    drop_secret_keys(&out)
}

fn re_step() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[1-9][0-9]{0,5}[smhd]$").expect("step regex"))
}

pub fn validate_promql(raw: &str) -> Result<String, McpError> {
    let clean = validate_no_control_chars(raw.trim(), "query", 1024)?;
    if clean.is_empty() {
        return Err(McpError::Validation(
            "PromQL query must not be empty".to_string(),
        ));
    }
    Ok(clean)
}

pub fn validate_step(raw: &str) -> Result<String, McpError> {
    let s = raw.trim();
    if !re_step().is_match(s) {
        return Err(McpError::Validation(
            "step must be a positive duration like '15s', '1m', '5m', or '1h'".to_string(),
        ));
    }
    Ok(s.to_string())
}

fn step_to_seconds(step: &str) -> Option<u64> {
    let unit = step.chars().last()?;
    let num: u64 = step[..step.len() - 1].parse().ok()?;
    let mult = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86400,
        _ => return None,
    };
    num.checked_mul(mult)
}

// 1. promql_instant_query
struct PromqlInstantQueryTool(Arc<MetricsClient>);

#[async_trait]
impl ToolHandler for PromqlInstantQueryTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "promql_instant_query".to_string(),
            description:
                "Execute a read-only PromQL instant query against Prometheus or VictoriaMetrics."
                    .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "PromQL expression" },
                    "time": { "type": "string", "description": "Optional RFC3339 or Unix timestamp" },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 30, "default": 10 }
                },
                "required": ["query"]
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let q = validate_promql(req_str(&args, "query")?)?;
        let timeout_secs = opt_i64(&args, "timeout_secs")?.unwrap_or(10);
        if !(1..=30).contains(&timeout_secs) {
            return Err(McpError::Validation(
                "timeout_secs must be 1..=30".to_string(),
            ));
        }
        let mut params = vec![
            ("query".to_string(), q),
            ("timeout".to_string(), format!("{timeout_secs}s")),
        ];
        if let Some(t) = opt_str(&args, "time")? {
            params.push((
                "time".to_string(),
                validate_no_control_chars(t.trim(), "time", 64)?,
            ));
        }
        let raw = self.0.prometheus_get("/api/v1/query", &params).await?;
        Ok(project_prom(&raw))
    }
}

// 2. promql_range_query
struct PromqlRangeQueryTool(Arc<MetricsClient>);

#[async_trait]
impl ToolHandler for PromqlRangeQueryTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "promql_range_query".to_string(),
            description: "Execute a read-only PromQL range query with strict step, point-cap (<=1000), and timeout validation."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "start": { "type": "string", "description": "Unix epoch seconds or RFC3339" },
                    "end": { "type": "string", "description": "Unix epoch seconds or RFC3339" },
                    "step": { "type": "string", "description": "Duration e.g. '60s', '5m', '1h'" },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 30, "default": 10 }
                },
                "required": ["query", "start", "end", "step"]
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let q = validate_promql(req_str(&args, "query")?)?;
        let start = validate_no_control_chars(req_str(&args, "start")?.trim(), "start", 64)?;
        let end = validate_no_control_chars(req_str(&args, "end")?.trim(), "end", 64)?;
        let step = validate_step(req_str(&args, "step")?)?;
        let timeout_secs = opt_i64(&args, "timeout_secs")?.unwrap_or(10);
        if !(1..=30).contains(&timeout_secs) {
            return Err(McpError::Validation(
                "timeout_secs must be 1..=30".to_string(),
            ));
        }

        // Enforce max 1000 points when start & end are numeric Unix timestamps
        if let (Ok(s_ts), Ok(e_ts), Some(step_s)) = (
            start.parse::<i64>(),
            end.parse::<i64>(),
            step_to_seconds(&step),
        ) {
            if e_ts <= s_ts {
                return Err(McpError::Validation(
                    "end timestamp must be greater than start timestamp".to_string(),
                ));
            }
            let points = ((e_ts - s_ts) as u64) / step_s.max(1);
            if points > 1000 {
                return Err(McpError::Validation(format!(
                    "range query would return ~{points} points; maximum allowed is 1000 (increase step)"
                )));
            }
        }

        let params = vec![
            ("query".to_string(), q),
            ("start".to_string(), start),
            ("end".to_string(), end),
            ("step".to_string(), step),
            ("timeout".to_string(), format!("{timeout_secs}s")),
        ];
        let raw = self
            .0
            .prometheus_get("/api/v1/query_range", &params)
            .await?;
        Ok(project_prom(&raw))
    }
}

// 3. list_active_alerts
struct ListActiveAlertsTool(Arc<MetricsClient>);

#[async_trait]
impl ToolHandler for ListActiveAlertsTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_active_alerts".to_string(),
            description: "List currently firing or pending alerts from Prometheus/VictoriaMetrics."
                .to_string(),
            input_schema: json!({ "type": "object", "properties": {} }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, _args: Value) -> Result<Value, McpError> {
        let raw = self.0.prometheus_get("/api/v1/alerts", &[]).await?;
        let mut out = project(&raw, &["status", "errorType", "error", "warnings"]);
        if let Some(data) = raw.get("data") {
            let mut data_out = project(data, &[]);
            if let Some(alerts) = data.get("alerts") {
                if let Some(obj) = data_out.as_object_mut() {
                    obj.insert(
                        "alerts".to_string(),
                        project_each(
                            alerts,
                            &["labels", "annotations", "state", "activeAt", "value"],
                        ),
                    );
                }
            }
            if let Some(obj) = out.as_object_mut() {
                obj.insert("data".to_string(), data_out);
            }
        }
        Ok(drop_secret_keys(&out))
    }
}

// 4. list_alert_rules
struct ListAlertRulesTool(Arc<MetricsClient>);

#[async_trait]
impl ToolHandler for ListAlertRulesTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_alert_rules".to_string(),
            description:
                "List alerting and recording rules configured on Prometheus/VictoriaMetrics."
                    .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "rule_type": { "type": "string", "enum": ["alert", "record"] }
                }
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let mut params = Vec::new();
        if let Some(rt) = opt_str(&args, "rule_type")? {
            if rt != "alert" && rt != "record" {
                return Err(McpError::Validation(
                    "rule_type must be 'alert' or 'record'".to_string(),
                ));
            }
            params.push(("type".to_string(), rt.to_string()));
        }
        let raw = self.0.prometheus_get("/api/v1/rules", &params).await?;
        Ok(project_prom_rules(&raw))
    }
}

// 5. list_targets
struct ListTargetsTool(Arc<MetricsClient>);

#[async_trait]
impl ToolHandler for ListTargetsTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_targets".to_string(),
            description: "List Prometheus scrape targets and their health status.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "state": { "type": "string", "enum": ["active", "dropped", "any"] }
                }
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let mut params = Vec::new();
        if let Some(st) = opt_str(&args, "state")? {
            if !matches!(st, "active" | "dropped" | "any") {
                return Err(McpError::Validation(
                    "state must be 'active', 'dropped', or 'any'".to_string(),
                ));
            }
            params.push(("state".to_string(), st.to_string()));
        }
        let raw = self.0.prometheus_get("/api/v1/targets", &params).await?;
        Ok(project_prom_targets(&raw))
    }
}

// 6. list_metric_names
struct ListMetricNamesTool(Arc<MetricsClient>);

#[async_trait]
impl ToolHandler for ListMetricNamesTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_metric_names".to_string(),
            description:
                "List available metric names (__name__ label values) with optional prefix filter."
                    .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "prefix": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 }
                }
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let prefix = match opt_str(&args, "prefix")? {
            Some(p) => Some(validate_no_control_chars(p.trim(), "prefix", 128)?),
            None => None,
        };
        let limit = opt_i64(&args, "limit")?.unwrap_or(100);
        if !(1..=500).contains(&limit) {
            return Err(McpError::Validation("limit must be 1..=500".to_string()));
        }

        let resp = self
            .0
            .prometheus_get("/api/v1/label/__name__/values", &[])
            .await?;
        let names: Vec<String> = resp
            .get("data")
            .and_then(|d| d.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .filter(|name| match &prefix {
                        Some(p) if !p.is_empty() => name.starts_with(p.as_str()),
                        _ => true,
                    })
                    .take(limit as usize)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();

        Ok(json!({ "count": names.len(), "metrics": names }))
    }
}

// 7. get_uptime_kuma_status
struct GetUptimeKumaStatusTool(Arc<MetricsClient>);

#[async_trait]
impl ToolHandler for GetUptimeKumaStatusTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_uptime_kuma_status".to_string(),
            description: "Fetch and parse Uptime Kuma /metrics into structured monitor health, latency, and TLS cert days."
                .to_string(),
            input_schema: json!({ "type": "object", "properties": {} }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, _args: Value) -> Result<Value, McpError> {
        let body = self.0.fetch_uptime_kuma_metrics().await?;
        Ok(drop_secret_keys(&parse_uptime_kuma_exposition(&body)))
    }
}

pub fn register_all(registry: &mut ToolRegistry, client: Arc<MetricsClient>) {
    registry.register(PromqlInstantQueryTool(Arc::clone(&client)));
    registry.register(PromqlRangeQueryTool(Arc::clone(&client)));
    registry.register(ListActiveAlertsTool(Arc::clone(&client)));
    registry.register(ListAlertRulesTool(Arc::clone(&client)));
    registry.register(ListTargetsTool(Arc::clone(&client)));
    registry.register(ListMetricNamesTool(Arc::clone(&client)));
    registry.register(GetUptimeKumaStatusTool(client));
}
