use async_trait::async_trait;
use mcp_core::error::McpError;
use mcp_core::server::HealthProbe;
use mcp_core::tls::build_http_client;
use reqwest::Method;
use serde_json::{json, Value};

use crate::config::HomeAssistantConfig;
use crate::validate::sanitize_log_line;

#[derive(Clone)]
pub struct HomeAssistantClient {
    http: reqwest::Client,
    config: HomeAssistantConfig,
}

impl HomeAssistantClient {
    pub fn new(config: HomeAssistantConfig) -> Result<Self, McpError> {
        let http = build_http_client(config.tls_fingerprint.as_deref(), config.timeout_secs)?;
        Ok(Self { http, config })
    }

    pub async fn request_json(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> Result<Value, McpError> {
        let url = format!("{}{}", self.config.base_url, path);
        let mut req = self
            .http
            .request(method.clone(), &url)
            .bearer_auth(&self.config.token)
            .header(reqwest::header::ACCEPT, "application/json");

        if !query.is_empty() {
            req = req.query(query);
        }
        if let Some(payload) = body {
            req = req.json(payload);
        }

        let resp = req.send().await.map_err(|e| {
            let msg = if e.is_timeout() {
                format!("Home Assistant {method} {path} timed out")
            } else {
                format!("Home Assistant {method} {path} connection failed")
            };
            McpError::Upstream {
                status: 502,
                message: msg,
            }
        })?;

        let status = resp.status();
        let text = mcp_core::upstream::read_text(resp)
            .await
            .unwrap_or_default();

        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(McpError::NotFound(format!(
                "Home Assistant resource not found: {path}"
            )));
        }
        if !status.is_success() {
            return Err(McpError::Upstream {
                status: status.as_u16(),
                message: sanitize_error_body(&text),
            });
        }

        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Ok(json!({ "ok": true }));
        }
        match serde_json::from_str::<Value>(trimmed) {
            Ok(v) => Ok(v),
            Err(_) if trimmed.starts_with('<') => Err(McpError::Upstream {
                status: 502,
                message: format!(
                    "Home Assistant {method} {path} answered with a web page, not with data"
                ),
            }),
            Err(_) => Ok(json!({ "text": trimmed.chars().take(4096).collect::<String>() })),
        }
    }

    pub async fn request_text(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<String, McpError> {
        let url = format!("{}{}", self.config.base_url, path);
        let mut req = self
            .http
            .request(method.clone(), &url)
            .bearer_auth(&self.config.token);

        if let Some(payload) = body {
            req = req.json(payload);
        }

        let resp = req.send().await.map_err(|e| {
            let msg = if e.is_timeout() {
                format!("Home Assistant {method} {path} timed out")
            } else {
                format!("Home Assistant {method} {path} connection failed")
            };
            McpError::Upstream {
                status: 502,
                message: msg,
            }
        })?;

        let status = resp.status();
        let text = mcp_core::upstream::read_text(resp)
            .await
            .unwrap_or_default();
        if !status.is_success() {
            return Err(McpError::Upstream {
                status: status.as_u16(),
                message: sanitize_error_body(&text),
            });
        }
        Ok(text)
    }

    pub async fn check_health(&self) -> bool {
        self.request_json(Method::GET, "/api/", &[], None)
            .await
            .is_ok()
    }

    pub fn owner_devices(&self) -> &[String] {
        &self.config.owner_devices
    }

    pub fn allowed_actions(&self) -> &[String] {
        &self.config.allowed_actions
    }
}

fn sanitize_error_body(body: &str) -> String {
    if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(body) {
        if let Some(msg) = map.get("message").and_then(|v| v.as_str()) {
            return sanitize_log_line(msg);
        }
    }
    let cleaned = sanitize_log_line(body.trim());
    if cleaned.is_empty() {
        "upstream error".to_string()
    } else {
        cleaned
    }
}

pub struct HomeAssistantHealthProbe {
    client: HomeAssistantClient,
}

impl HomeAssistantHealthProbe {
    pub fn new(client: HomeAssistantClient) -> Self {
        Self { client }
    }
}

#[async_trait]
impl HealthProbe for HomeAssistantHealthProbe {
    async fn check(&self) -> (bool, bool) {
        (true, self.client.check_health().await)
    }
}
