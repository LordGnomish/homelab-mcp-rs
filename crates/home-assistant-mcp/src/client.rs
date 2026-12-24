use async_trait::async_trait;
use mcp_core::error::McpError;
use mcp_core::server::HealthProbe;
use mcp_core::tls::build_http_client;
use mcp_core::upstream::{kind_for_method, send, Answer, CallKind, Good};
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
        let good = Good {
            empty: Some(json!({ "ok": true })),
            text: Some("text"),
        };
        let answer = self.request(method, path, query, body).await?;
        answer.json(good).await
    }

    /// All entities, one after the other, because there can be thousands.
    pub async fn each_state(&self, each: impl FnMut(Value) + Send) -> Result<(), McpError> {
        let answer = self.request(Method::GET, "/api/states", &[], None).await?;
        answer.each(each).await
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> Result<Answer, McpError> {
        let kind = match path {
            "/api/config/core/check_config" => CallKind::Read,
            _ => kind_for_method(&method),
        };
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

        let answer = send("Home Assistant", req, kind).await?;
        if answer.status() == 404 {
            return Err(McpError::NotFound(format!(
                "Home Assistant resource not found: {path}"
            )));
        }
        answer.success(sanitize_error_body).await
    }

    /// For an answer in plain text. It can be empty: a template without a result, a log without an
    /// entry.
    pub async fn request_text(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Answer, McpError> {
        let url = format!("{}{}", self.config.base_url, path);
        let mut req = self
            .http
            .request(method, &url)
            .bearer_auth(&self.config.token);

        if let Some(payload) = body {
            req = req.json(payload);
        }

        let answer = send("Home Assistant", req, CallKind::Read).await?;
        answer.success(sanitize_error_body).await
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

    pub fn allowed_entities(&self) -> &[String] {
        &self.config.allowed_entities
    }

    pub fn templates_enabled(&self) -> bool {
        self.config.templates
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
