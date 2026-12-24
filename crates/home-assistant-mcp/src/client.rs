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
        let kind = if method == Method::GET || path == "/api/config/core/check_config" {
            mcp_core::upstream::CallKind::Read
        } else {
            mcp_core::upstream::CallKind::Write
        };
        self.request_json_kind(method, path, query, body, kind)
            .await
    }

    async fn request_json_kind(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
        kind: mcp_core::upstream::CallKind,
    ) -> Result<Value, McpError> {
        let url = format!("{}{}", self.config.base_url, path);
        let mut req = self
            .http
            .request(method, &url)
            .bearer_auth(&self.config.token)
            .header(reqwest::header::ACCEPT, "application/json");

        if !query.is_empty() {
            req = req.query(query);
        }
        if let Some(payload) = body {
            req = req.json(payload);
        }

        let answer = mcp_core::upstream::send(req, kind).await?;
        if answer.status == 404 {
            return Err(McpError::NotFound(
                "Home Assistant resource not found".to_string(),
            ));
        }
        if !answer.success() {
            return Err(McpError::Upstream {
                status: answer.status,
                message: sanitize_error_body(&answer.text),
            });
        }
        if answer.text.trim_start().starts_with('<') {
            return Err(McpError::Upstream {
                status: answer.status,
                message: "Home Assistant answered with a web page, not with data".to_string(),
            });
        }
        mcp_core::upstream::parse_json(&answer, kind, json!({ "ok": true }))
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
            .request(method, &url)
            .bearer_auth(&self.config.token);

        if let Some(payload) = body {
            req = req.json(payload);
        }

        let kind = mcp_core::upstream::CallKind::Read;
        let answer = mcp_core::upstream::send(req, kind).await?;
        if !answer.success() {
            return Err(McpError::Upstream {
                status: answer.status,
                message: sanitize_error_body(&answer.text),
            });
        }
        mcp_core::upstream::parse_text(&answer, kind)
    }

    pub async fn check_health(&self) -> bool {
        self.request_json_kind(
            Method::GET,
            "/api/",
            &[],
            None,
            mcp_core::upstream::CallKind::Health,
        )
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
