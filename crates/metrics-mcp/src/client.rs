use std::collections::BTreeMap;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use mcp_core::error::McpError;
use mcp_core::server::HealthProbe;
use mcp_core::tls::build_http_client;
use serde_json::{json, Value};

#[derive(Clone)]
pub struct MetricsClient {
    http: reqwest::Client,
    prometheus_base_url: Option<String>,
    prometheus_bearer: Option<String>,
    uptime_kuma_metrics_url: Option<String>,
    uptime_kuma_auth_header: Option<String>,
}

impl MetricsClient {
    pub fn from_env() -> Result<Self, McpError> {
        let prometheus_base_url = std::env::var("PROMETHEUS_BASE_URL")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty());
        let prometheus_bearer = std::env::var("PROMETHEUS_BEARER_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let uptime_kuma_metrics_url = std::env::var("UPTIME_KUMA_METRICS_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let uptime_kuma_auth_header = std::env::var("UPTIME_KUMA_API_KEY")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(|key| format!("Basic {}", B64.encode(format!(":{key}"))));

        if prometheus_base_url.is_none() && uptime_kuma_metrics_url.is_none() {
            return Err(McpError::Config(
                "At least one of PROMETHEUS_BASE_URL or UPTIME_KUMA_METRICS_URL must be configured"
                    .to_string(),
            ));
        }

        let tls_fp = std::env::var("METRICS_TLS_FINGERPRINT").ok();
        let timeout_secs: u64 = std::env::var("METRICS_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(10)
            .clamp(2, 30);

        let http = build_http_client(tls_fp.as_deref(), timeout_secs)?;
        Ok(Self {
            http,
            prometheus_base_url,
            prometheus_bearer,
            uptime_kuma_metrics_url,
            uptime_kuma_auth_header,
        })
    }

    #[allow(dead_code)]
    pub fn new_for_test(prom_url: Option<String>, kuma_url: Option<String>) -> Self {
        let http = build_http_client(None, 10).expect("test http client");
        Self {
            http,
            prometheus_base_url: prom_url.map(|s| s.trim_end_matches('/').to_string()),
            prometheus_bearer: None,
            uptime_kuma_metrics_url: kuma_url,
            uptime_kuma_auth_header: None,
        }
    }

    pub async fn prometheus_get(
        &self,
        path: &str,
        query: &[(String, String)],
    ) -> Result<Value, McpError> {
        let base = self
            .prometheus_base_url
            .as_deref()
            .ok_or_else(|| McpError::Config("PROMETHEUS_BASE_URL is not configured".to_string()))?;
        let url = format!("{base}{path}");
        let mut req = self
            .http
            .get(&url)
            .header("Accept", "application/json")
            .query(query);
        if let Some(ref tok) = self.prometheus_bearer {
            req = req.header("Authorization", format!("Bearer {tok}"));
        }
        let resp = req.send().await.map_err(|e| McpError::Upstream {
            status: 502,
            message: format!("Prometheus/VictoriaMetrics request failed: {e}"),
        })?;
        let status = resp.status();
        let text = mcp_core::upstream::read_text(resp)
            .await
            .unwrap_or_default();
        if !status.is_success() {
            return Err(McpError::Upstream {
                status: status.as_u16(),
                message: text.chars().take(400).collect(),
            });
        }
        serde_json::from_str(&text)
            .map_err(|e| McpError::Internal(format!("Invalid Prometheus JSON response: {e}")))
    }

    pub async fn fetch_uptime_kuma_metrics(&self) -> Result<String, McpError> {
        let url = self.uptime_kuma_metrics_url.as_deref().ok_or_else(|| {
            McpError::Config("UPTIME_KUMA_METRICS_URL is not configured".to_string())
        })?;
        let mut req = self.http.get(url).header("Accept", "text/plain");
        if let Some(ref auth) = self.uptime_kuma_auth_header {
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await.map_err(|e| McpError::Upstream {
            status: 502,
            message: format!("Uptime Kuma /metrics request failed: {e}"),
        })?;
        let status = resp.status();
        let text = mcp_core::upstream::read_text(resp)
            .await
            .unwrap_or_default();
        if !status.is_success() {
            return Err(McpError::Upstream {
                status: status.as_u16(),
                message: text.chars().take(300).collect(),
            });
        }
        Ok(text)
    }
}

/// Parse Uptime Kuma Prometheus exposition format into structured per-monitor status records.
pub fn parse_uptime_kuma_exposition(text: &str) -> Value {
    #[derive(Default)]
    struct MonitorRec {
        name: String,
        monitor_type: Option<String>,
        url: Option<String>,
        status: Option<i64>,
        response_time_ms: Option<f64>,
        cert_days_remaining: Option<f64>,
        cert_is_valid: Option<bool>,
    }

    let mut monitors: BTreeMap<String, MonitorRec> = BTreeMap::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(brace_open) = line.find('{') else {
            continue;
        };
        let Some(brace_close) = line.rfind('}') else {
            continue;
        };
        if brace_close <= brace_open {
            continue;
        }
        let metric_name = line[..brace_open].trim();
        if !matches!(
            metric_name,
            "monitor_status"
                | "monitor_response_time"
                | "monitor_cert_days_remaining"
                | "monitor_cert_is_valid"
        ) {
            continue;
        }
        let labels_str = &line[brace_open + 1..brace_close];
        let val_str = line[brace_close + 1..]
            .split_whitespace()
            .next()
            .unwrap_or("");
        let Ok(val) = val_str.parse::<f64>() else {
            continue;
        };

        let labels = parse_prom_labels(labels_str);
        let name = labels
            .get("monitor_name")
            .cloned()
            .unwrap_or_else(|| "unknown".to_string());
        let entry = monitors.entry(name.clone()).or_insert_with(|| MonitorRec {
            name,
            ..Default::default()
        });
        if entry.monitor_type.is_none() {
            entry.monitor_type = labels.get("monitor_type").cloned();
        }
        if entry.url.is_none() {
            entry.url = labels.get("monitor_url").cloned();
        }

        match metric_name {
            "monitor_status" => entry.status = Some(val as i64),
            "monitor_response_time" => entry.response_time_ms = Some(val),
            "monitor_cert_days_remaining" => entry.cert_days_remaining = Some(val),
            "monitor_cert_is_valid" => entry.cert_is_valid = Some(val >= 0.5),
            _ => {}
        }
    }

    let mut up = 0usize;
    let mut down = 0usize;
    let mut pending = 0usize;
    let mut maintenance = 0usize;

    let items: Vec<Value> = monitors
        .into_values()
        .map(|m| {
            let status_label = match m.status {
                Some(1) => {
                    up += 1;
                    "up"
                }
                Some(0) => {
                    down += 1;
                    "down"
                }
                Some(2) => {
                    pending += 1;
                    "pending"
                }
                Some(3) => {
                    maintenance += 1;
                    "maintenance"
                }
                _ => "unknown",
            };
            json!({
                "name": m.name,
                "type": m.monitor_type,
                "url": m.url,
                "status": status_label,
                "status_code": m.status,
                "response_time_ms": m.response_time_ms,
                "cert_days_remaining": m.cert_days_remaining,
                "cert_is_valid": m.cert_is_valid,
            })
        })
        .collect();

    json!({
        "total": items.len(),
        "summary": {
            "up": up,
            "down": down,
            "pending": pending,
            "maintenance": maintenance,
        },
        "monitors": items,
    })
}

fn parse_prom_labels(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b',' || bytes[i] == b' ') {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key = raw[key_start..i].trim().to_string();
        i += 1; // skip '='
        if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut val = String::new();
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                    val.push(bytes[i] as char);
                    i += 1;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    val.push(bytes[i] as char);
                    i += 1;
                }
            }
            if !key.is_empty() {
                map.insert(key, val);
            }
        }
    }
    map
}

#[async_trait]
impl HealthProbe for MetricsClient {
    async fn check(&self) -> (bool, bool) {
        let mut any_ok = false;
        if self.prometheus_base_url.is_some()
            && self
                .prometheus_get("/api/v1/status/buildinfo", &[])
                .await
                .is_ok()
        {
            any_ok = true;
        }
        if self.uptime_kuma_metrics_url.is_some() && self.fetch_uptime_kuma_metrics().await.is_ok()
        {
            any_ok = true;
        }
        (true, any_ok)
    }
}
