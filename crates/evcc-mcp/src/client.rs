use std::sync::Arc;

use async_trait::async_trait;
use mcp_core::error::McpError;
use mcp_core::project::{not_there, unpack};
use mcp_core::server::HealthProbe;
use mcp_core::tls::build_http_client;
use mcp_core::upstream::{kind_for_method, send, CallKind, Good};
use reqwest::Method;
use serde_json::{json, Value};
use tokio::sync::RwLock;

use crate::config::EvccConfig;

#[derive(Clone)]
pub struct EvccClient {
    http: reqwest::Client,
    config: EvccConfig,
    session_cookie: Arc<RwLock<Option<String>>>,
}

impl EvccClient {
    pub fn new(config: EvccConfig) -> Result<Self, McpError> {
        let http = build_http_client(config.tls_fingerprint.as_deref(), config.timeout_secs)?;
        Ok(Self {
            http,
            config,
            session_cookie: Arc::new(RwLock::new(None)),
        })
    }

    pub fn is_read_only(&self) -> bool {
        self.config.read_only
    }

    async fn ensure_password_session(&self) -> Result<Option<String>, McpError> {
        if self.config.api_token.is_some() {
            return Ok(None);
        }
        let Some(ref password) = self.config.password else {
            return Ok(None);
        };
        if let Some(cookie) = self.session_cookie.read().await.clone() {
            return Ok(Some(cookie));
        }

        let login_url = format!("{}/api/auth/login", self.config.base_url);
        let req = self
            .http
            .post(&login_url)
            .header(reqwest::header::ACCEPT, "application/json")
            .json(&json!({ "password": password }));
        // Only the cookie counts, so the body is not read.
        let failed = |_: &str| "evcc password authentication failed".to_string();
        let answer = send("evcc", req, CallKind::Read).await?;
        let answer = answer.success(failed).await?;

        if let Some(set_cookie) = answer.cookie() {
            let cookie_pair = set_cookie
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            if !cookie_pair.is_empty() {
                *self.session_cookie.write().await = Some(cookie_pair.clone());
                return Ok(Some(cookie_pair));
            }
        }
        Ok(None)
    }

    pub async fn request(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        allow_404: bool,
    ) -> Result<Option<Value>, McpError> {
        self.request_with_json(method, path, query, None, allow_404)
            .await
    }

    pub async fn request_with_json(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
        allow_404: bool,
    ) -> Result<Option<Value>, McpError> {
        let url = format!("{}{}", self.config.base_url, path);
        let mut req = self
            .http
            .request(method.clone(), &url)
            .header(reqwest::header::ACCEPT, "application/json");

        if !query.is_empty() {
            req = req.query(query);
        }

        if let Some(json_body) = body {
            req = req.json(json_body);
        }

        if let Some(ref token) = self.config.api_token {
            req = req.bearer_auth(token);
        } else {
            let login = self.ensure_password_session().await;
            if let Some(cookie) = login.map_err(McpError::before_write)? {
                req = req.header(reqwest::header::COOKIE, cookie);
            }
        }

        let answer = send("evcc", req, kind_for_method(&method)).await?;
        if allow_404 && answer.status() == 404 {
            return Ok(None);
        }

        if answer.status() == 401 && self.config.password.is_some() {
            *self.session_cookie.write().await = None;
        }

        let failed = |page: &str| {
            let detail = extract_sanitized_error(page);
            format!("evcc {method} {path} failed: {detail}")
        };
        let good = Good {
            empty: Some(json!({ "ok": true })),
            text: Some("text"),
        };
        let data = answer.success(failed).await?.json(good).await?;
        // Older versions, such as 0.200, pack their answers into `result`.
        Ok(Some(match method {
            Method::GET => unpack(data, "result"),
            _ => data,
        }))
    }

    /// The state of the site. evcc always lists its loadpoints there, also if it has none.
    pub async fn state(&self) -> Result<Value, McpError> {
        let state = self.request(Method::GET, "/api/state", &[], false).await?;
        match state.filter(|state| state["loadpoints"].is_array()) {
            Some(state) => Ok(state),
            None => Err(not_there("loadpoints")),
        }
    }

    pub async fn check_health(&self) -> bool {
        if self
            .request(Method::GET, "/api/health", &[], false)
            .await
            .is_ok()
        {
            return true;
        }
        self.request(Method::GET, "/api/state", &[], false)
            .await
            .is_ok()
    }
}

fn extract_sanitized_error(body: &str) -> String {
    if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(body) {
        if let Some(err) = map.get("error").and_then(|v| v.as_str()) {
            return err.chars().take(250).collect();
        }
    }
    let clean: String = body
        .trim()
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(250)
        .collect();
    if clean.is_empty() {
        "upstream error".to_string()
    } else {
        clean
    }
}

pub struct EvccHealthProbe {
    client: EvccClient,
}

impl EvccHealthProbe {
    pub fn new(client: EvccClient) -> Self {
        Self { client }
    }
}

#[async_trait]
impl HealthProbe for EvccHealthProbe {
    async fn check(&self) -> (bool, bool) {
        (true, self.client.check_health().await)
    }
}
