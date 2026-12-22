use std::sync::OnceLock;

use async_trait::async_trait;
use mcp_core::audit::AuditLogger;
use mcp_core::error::McpError;
use mcp_core::server::HealthProbe;
use mcp_core::tls::build_http_client;
use regex::Regex;
use reqwest::Method;
use serde_json::{json, Value};

pub const DEFAULT_PROXMOX_BASE_URL: &str = "https://192.0.2.10:8006";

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

fn re_token_id() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+![A-Za-z0-9_.-]+$").expect("valid regex")
    })
}

#[derive(Clone)]
pub struct ProxmoxClient {
    base_url: String,
    auth_header: String,
    http: reqwest::Client,
    audit: AuditLogger,
    read_only: bool,
}

impl ProxmoxClient {
    pub fn from_env() -> Result<Self, McpError> {
        let base_url = std::env::var("PROXMOX_BASE_URL")
            .unwrap_or_else(|_| DEFAULT_PROXMOX_BASE_URL.to_string())
            .trim()
            .trim_end_matches('/')
            .to_string();
        if !base_url.starts_with("https://") && !base_url.starts_with("http://") {
            return Err(McpError::Config(
                "PROXMOX_BASE_URL must start with https:// or http://".to_string(),
            ));
        }

        let token_id = std::env::var("PROXMOX_API_TOKEN_ID")
            .unwrap_or_default()
            .trim()
            .to_string();
        let token_secret = std::env::var("PROXMOX_API_TOKEN_SECRET")
            .unwrap_or_default()
            .trim()
            .to_string();

        let auth_header = if !token_id.is_empty() && !token_secret.is_empty() {
            if !re_token_id().is_match(&token_id) {
                return Err(McpError::Config(
                    "PROXMOX_API_TOKEN_ID must match user@realm!tokenid".to_string(),
                ));
            }
            format!("PVEAPIToken={token_id}={token_secret}")
        } else {
            String::new()
        };

        let fingerprint = std::env::var("PROXMOX_TLS_FINGERPRINT").ok();
        let http = build_http_client(fingerprint.as_deref(), 20)?;
        let read_only = parse_bool_env("PROXMOX_READ_ONLY", false)?;

        Ok(Self {
            base_url,
            auth_header,
            http,
            audit: AuditLogger::new("proxmox-mcp"),
            read_only,
        })
    }

    #[cfg(test)]
    pub fn new_for_test_with_audit(
        base_url: String,
        token_id: &str,
        token_secret: &str,
        audit: AuditLogger,
    ) -> Self {
        let mut client = Self::new_for_test(base_url, token_id, token_secret);
        client.audit = audit;
        client
    }

    #[cfg(test)]
    pub fn new_for_test_read_only(
        base_url: String,
        token_id: &str,
        token_secret: &str,
        read_only: bool,
    ) -> Self {
        let mut client = Self::new_for_test(base_url, token_id, token_secret);
        client.read_only = read_only;
        client
    }

    #[cfg(test)]
    pub fn new_for_test(base_url: String, token_id: &str, token_secret: &str) -> Self {
        let http = build_http_client(None, 10).expect("test http client");
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            auth_header: format!("PVEAPIToken={token_id}={token_secret}"),
            http,
            audit: AuditLogger::new("proxmox-mcp"),
            read_only: false,
        }
    }

    pub fn is_configured(&self) -> bool {
        !self.auth_header.is_empty()
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub fn audit(&self) -> &AuditLogger {
        &self.audit
    }

    pub async fn request(
        &self,
        method: Method,
        path: &str,
        query: Option<&[(String, String)]>,
        form_data: Option<&[(String, String)]>,
    ) -> Result<Value, McpError> {
        if self.auth_header.is_empty() {
            return Err(McpError::Config(
                "PROXMOX_API_TOKEN_ID and PROXMOX_API_TOKEN_SECRET must be configured".to_string(),
            ));
        }

        let url = format!("{}/api2/json{}", self.base_url, path);
        let mut req = self
            .http
            .request(method, &url)
            .header("Authorization", &self.auth_header)
            .header("Accept", "application/json");

        if let Some(q) = query {
            req = req.query(q);
        }
        if let Some(form) = form_data {
            req = req.form(form);
        }

        let resp = req.send().await.map_err(|e| McpError::Upstream {
            status: 502,
            message: format!("Proxmox transport error: {e}"),
        })?;

        let status = resp.status();
        let body_text = resp.text().await.unwrap_or_default();

        if !status.is_success() {
            let excerpt: String = body_text.chars().take(240).collect();
            return Err(McpError::Upstream {
                status: status.as_u16(),
                message: if excerpt.is_empty() {
                    status.canonical_reason().unwrap_or("error").to_string()
                } else {
                    excerpt
                },
            });
        }

        let parsed: Value = serde_json::from_str(&body_text).map_err(|_| McpError::Upstream {
            status: 502,
            message: "Invalid JSON response from Proxmox API".to_string(),
        })?;

        Ok(parsed.get("data").cloned().unwrap_or(parsed))
    }

    pub async fn get(
        &self,
        path: &str,
        query: Option<&[(String, String)]>,
    ) -> Result<Value, McpError> {
        self.request(Method::GET, path, query, None).await
    }

    pub async fn audited_post(
        &self,
        tool: &str,
        target: &str,
        action: &str,
        path: &str,
        form_data: Option<&[(String, String)]>,
        audit_details: Value,
    ) -> Result<Value, McpError> {
        match self.request(Method::POST, path, None, form_data).await {
            Ok(upid) => {
                self.audit.log(
                    tool,
                    target,
                    action,
                    "ok",
                    &json!({"args": audit_details, "upid": upid}),
                );
                Ok(json!({ "status": "submitted", "upid": upid }))
            }
            Err(err) => {
                self.audit.log(
                    tool,
                    target,
                    action,
                    "error",
                    &json!({"args": audit_details, "error": err.to_string()}),
                );
                Err(err)
            }
        }
    }

    pub async fn audited_delete(
        &self,
        tool: &str,
        target: &str,
        action: &str,
        path: &str,
        query: Option<&[(String, String)]>,
        audit_details: Value,
    ) -> Result<Value, McpError> {
        match self.request(Method::DELETE, path, query, None).await {
            Ok(upid) => {
                self.audit.log(
                    tool,
                    target,
                    action,
                    "ok",
                    &json!({"args": audit_details, "upid": upid}),
                );
                Ok(json!({ "status": "submitted", "upid": upid }))
            }
            Err(err) => {
                self.audit.log(
                    tool,
                    target,
                    action,
                    "error",
                    &json!({"args": audit_details, "error": err.to_string()}),
                );
                Err(err)
            }
        }
    }
}

#[async_trait]
impl HealthProbe for ProxmoxClient {
    async fn check(&self) -> (bool, bool) {
        if !self.is_configured() {
            return (false, false);
        }
        let ok = self.get("/version", None).await.is_ok();
        (true, ok)
    }
}
