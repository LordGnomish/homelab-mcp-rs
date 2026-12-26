use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use mcp_core::args::{opt_i64, opt_str, req_str};
use mcp_core::error::McpError;
use mcp_core::project::{not_there, project_named_list, take_list};
use mcp_core::protocol::{ToolAnnotations, ToolDefinition, ToolHandler, ToolRegistry};
use mcp_core::validate::{rfc3339_to_unix_milliseconds, validate_no_control_chars};
use regex::Regex;
use serde_json::{json, Value};

use crate::client::{parse_uptime_kuma_exposition, MetricsClient};

/// The `data` of an answer, with the status and the messages around it.
fn project_prom(raw: Value, data_fields: &[&str]) -> Value {
    let around = ["status", "errorType", "error", "warnings", "infos"];
    project_named_list(raw, "data", data_fields, &around)
}

const QUERY_FIELDS: &[&str] = &[
    "resultType",
    "result",
    "result.metric.*",
    "result.{value,values}",
    "result.{histogram,histograms}",
    "result.{histogram,histograms}.{count,sum,buckets}",
];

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

fn decimal_milliseconds(raw: &str) -> Option<i64> {
    let (mantissa, exponent) = match raw.find(['e', 'E']) {
        Some(index) => {
            if raw[index + 1..].contains(['e', 'E']) {
                return None;
            }
            (&raw[..index], raw[index + 1..].parse::<i32>().ok()?)
        }
        None => (raw, 0),
    };
    let (negative, unsigned) = match mantissa.as_bytes().first() {
        Some(b'-') => (true, &mantissa[1..]),
        Some(b'+') => (false, &mantissa[1..]),
        _ => (false, mantissa),
    };
    let mut parts = unsigned.split('.');
    let integer = parts.next()?;
    let fraction = parts.next().unwrap_or("");
    if parts.next().is_some()
        || (integer.is_empty() && fraction.is_empty())
        || !integer.bytes().all(|byte| byte.is_ascii_digit())
        || !fraction.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let digits = format!("{integer}{fraction}");
    let significant = digits.trim_start_matches('0');
    if significant.is_empty() {
        return Some(0);
    }
    let scale = i64::from(exponent) - fraction.len() as i64 + 3;
    let value = if scale >= 0 {
        if scale > 19 {
            return None;
        }
        let mut value = significant.parse::<i128>().ok()?;
        for _ in 0..scale {
            value = value.checked_mul(10)?;
        }
        value
    } else {
        let divisor = (-scale) as usize;
        if divisor >= significant.len() {
            return None;
        }
        let split = significant.len() - divisor;
        if significant.as_bytes()[split..]
            .iter()
            .any(|digit| *digit != b'0')
        {
            return None;
        }
        significant[..split].parse::<i128>().ok()?
    };
    let signed = if negative {
        value.checked_neg()?
    } else {
        value
    };
    i64::try_from(signed).ok()
}

fn parse_unix_milliseconds(raw: &str) -> Option<i64> {
    let exact = decimal_milliseconds(raw)?;
    let upstream_ms = raw.parse::<f64>().ok()? * 1000.0;
    if upstream_ms.is_finite()
        && upstream_ms.fract() == 0.0
        && upstream_ms as i128 == i128::from(exact)
    {
        Some(exact)
    } else {
        None
    }
}

fn query_time(raw: &str, field: &str) -> Result<i64, McpError> {
    if let Some(milliseconds) = parse_unix_milliseconds(raw) {
        return Ok(milliseconds);
    }
    rfc3339_to_unix_milliseconds(raw).ok_or_else(|| {
        McpError::Validation(format!(
            "{field} must be an exactly representable millisecond Unix timestamp or RFC3339 time"
        ))
    })
}

fn validate_range(start: &str, end: &str, step: &str) -> Result<(), McpError> {
    let start_ms = query_time(start, "start")?;
    let end_ms = query_time(end, "end")?;
    if end_ms <= start_ms {
        return Err(McpError::Validation(
            "end timestamp must be greater than start timestamp".to_string(),
        ));
    }
    let step_ms = i128::from(
        step_to_seconds(step)
            .ok_or_else(|| McpError::Validation("step is too large".to_string()))?,
    ) * 1000;
    let samples = (i128::from(end_ms) - i128::from(start_ms)) / step_ms + 1;
    if samples > 1000 {
        return Err(McpError::Validation(format!(
            "range query would return {samples} points; maximum allowed is 1000 (increase step)"
        )));
    }
    Ok(())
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
        Ok(project_prom(raw, QUERY_FIELDS))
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

        validate_range(&start, &end, &step)?;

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
        Ok(project_prom(raw, QUERY_FIELDS))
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
        Ok(project_prom(
            raw,
            &[
                "alerts.{state,activeAt,keepFiringSince,value}",
                "alerts.{labels,annotations}.*",
            ],
        ))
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
        Ok(project_prom(
            raw,
            &[
                "groups.{name,file,interval,limit,evaluationTime,lastEvaluation}",
                "groups.rules.{name,type,query,duration,keepFiringFor,state,health,lastError}",
                "groups.rules.{evaluationTime,lastEvaluation}",
                "groups.rules.{labels,annotations}.*",
                "groups.rules.alerts.{state,activeAt,keepFiringSince,value}",
                "groups.rules.alerts.{labels,annotations}.*",
            ],
        ))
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
        Ok(project_prom(
            raw,
            &[
                "{activeTargets,droppedTargets}.{scrapePool,scrapeUrl,globalUrl,health,lastError}",
                "{activeTargets,droppedTargets}.{lastScrape,lastScrapeDuration}",
                "{activeTargets,droppedTargets}.{scrapeInterval,scrapeTimeout}",
                "{activeTargets,droppedTargets}.labels.*",
                "{activeTargets,droppedTargets}.discoveredLabels.{__address__,__metrics_path__,job}",
                "droppedTargetCounts.*",
            ],
        ))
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
        let all = take_list(resp, "/data", "names")?;
        let names: Vec<&str> = all
            .iter()
            .filter_map(Value::as_str)
            .filter(|name| name.starts_with(prefix.as_deref().unwrap_or("")))
            .take(limit as usize)
            .collect();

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
        // Uptime Kuma explains this metric also if it has no monitor yet.
        if !body.contains("monitor_status") {
            return Err(not_there("monitors"));
        }
        Ok(parse_uptime_kuma_exposition(&body))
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
