use std::collections::HashSet;

use async_trait::async_trait;
use mcp_core::audit::AuditLogger;
use mcp_core::error::McpError;
use mcp_core::server::HealthProbe;
use mcp_core::tls::build_http_client;
use reqwest::Method;
use serde_json::{json, Value};

pub const DEFAULT_HETZNER_API_BASE: &str = "https://api.hetzner.cloud/v1";

pub fn parse_bool_env(var_name: &str, default: bool) -> Result<bool, McpError> {
    match std::env::var(var_name) {
        Err(_) => Ok(default),
        Ok(raw) => {
            let v = raw.trim().to_ascii_lowercase();
            match v.as_str() {
                "" => Ok(default),
                "1" | "true" | "yes" => Ok(true),
                "0" | "false" | "no" => Ok(false),
                _ => Err(McpError::Config(format!(
                    "{var_name} must be a boolean (true/false/1/0), got '{raw}'"
                ))),
            }
        }
    }
}

pub fn parse_protected_servers(raw: &str) -> HashSet<String> {
    raw.split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Hetzner Cloud HTTP client supporting read-only GET queries and strictly guarded,
/// JSON-audited write operations (which can be globally disabled via HETZNER_READ_ONLY=true).
#[derive(Clone)]
pub struct HetznerClient {
    base_url: String,
    api_token: String,
    read_only: bool,
    protected_servers: HashSet<String>,
    http: reqwest::Client,
    audit: AuditLogger,
}

impl HetznerClient {
    pub fn from_env() -> Result<Self, McpError> {
        let base_url = std::env::var("HETZNER_API_BASE")
            .unwrap_or_else(|_| DEFAULT_HETZNER_API_BASE.to_string())
            .trim()
            .trim_end_matches('/')
            .to_string();
        let api_token = std::env::var("HETZNER_API_TOKEN")
            .unwrap_or_default()
            .trim()
            .to_string();
        let read_only = parse_bool_env("HETZNER_READ_ONLY", false)?;
        let protected_raw = std::env::var("HETZNER_PROTECTED_SERVERS").unwrap_or_default();
        let protected_servers = parse_protected_servers(&protected_raw);
        let http = build_http_client(None, 20)?;
        Ok(Self {
            base_url,
            api_token,
            read_only,
            protected_servers,
            http,
            audit: AuditLogger::new("hetzner-mcp"),
        })
    }

    #[cfg(test)]
    pub fn new_for_test(
        base_url: String,
        api_token: &str,
        read_only: bool,
        protected_servers: &[&str],
        audit: AuditLogger,
    ) -> Self {
        let http = build_http_client(None, 10).expect("test http client");
        let protected = protected_servers
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            api_token: api_token.to_string(),
            read_only,
            protected_servers: protected,
            http,
            audit,
        }
    }

    pub fn is_configured(&self) -> bool {
        !self.api_token.is_empty()
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub fn is_server_protected(&self, server_id: u64, server_name: &str) -> bool {
        if self.protected_servers.is_empty() {
            return false;
        }
        let id_str = server_id.to_string();
        let name_lower = server_name.trim().to_ascii_lowercase();
        self.protected_servers.contains(&id_str) || self.protected_servers.contains(&name_lower)
    }

    pub fn audit(&self) -> &AuditLogger {
        &self.audit
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        query: Option<&[(String, String)]>,
        json_body: Option<&Value>,
    ) -> Result<Value, McpError> {
        if method != Method::GET && self.read_only {
            return Err(McpError::Forbidden(
                "Write operations are disabled (HETZNER_READ_ONLY=true)".to_string(),
            ));
        }

        if self.api_token.is_empty() {
            return Err(McpError::Config(
                "HETZNER_API_TOKEN must be configured".to_string(),
            ));
        }

        let url = format!("{}{path}", self.base_url);
        let mut req = self
            .http
            .request(method, &url)
            .bearer_auth(&self.api_token)
            .header("Accept", "application/json");

        if let Some(q) = query {
            req = req.query(q);
        }
        if let Some(body) = json_body {
            req = req.json(body);
        }

        let resp = req.send().await.map_err(|e| McpError::Upstream {
            status: 502,
            message: format!("Hetzner API transport error: {e}"),
        })?;

        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            let excerpt: String = text.chars().take(240).collect();
            return Err(McpError::Upstream {
                status: status.as_u16(),
                message: if excerpt.is_empty() {
                    status.canonical_reason().unwrap_or("error").to_string()
                } else {
                    excerpt
                },
            });
        }

        if text.trim().is_empty() {
            return Ok(json!({ "status": "ok" }));
        }

        serde_json::from_str(&text).map_err(|_| McpError::Upstream {
            status: 502,
            message: "Invalid JSON response from Hetzner Cloud API".to_string(),
        })
    }

    /// Perform an HTTP GET against the Hetzner Cloud API.
    pub async fn get(
        &self,
        path: &str,
        query: Option<&[(String, String)]>,
    ) -> Result<Value, McpError> {
        self.request(Method::GET, path, query, None).await
    }

    /// Perform an HTTP POST with an optional JSON body against the Hetzner Cloud API.
    pub async fn post_json(&self, path: &str, body: Option<&Value>) -> Result<Value, McpError> {
        self.request(Method::POST, path, None, body).await
    }

    /// Perform an HTTP DELETE against the Hetzner Cloud API.
    pub async fn delete(&self, path: &str) -> Result<Value, McpError> {
        self.request(Method::DELETE, path, None, None).await
    }
}

#[async_trait]
impl HealthProbe for HetznerClient {
    async fn check(&self) -> (bool, bool) {
        if !self.is_configured() {
            return (false, false);
        }
        let ok = self
            .get(
                "/locations",
                Some(&[("per_page".to_string(), "1".to_string())]),
            )
            .await
            .is_ok();
        (true, ok)
    }
}
