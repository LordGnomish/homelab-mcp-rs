use std::collections::HashSet;

use async_trait::async_trait;
use mcp_core::audit::AuditLogger;
use mcp_core::error::McpError;
use mcp_core::server::HealthProbe;
use mcp_core::tls::build_http_client;
use mcp_core::upstream::{kind_for_method, send_json, Good};
use reqwest::Method;
use serde_json::{json, Value};

pub const DEFAULT_HETZNER_API_BASE: &str = "https://api.hetzner.cloud/v1";

/// Ids or names, separated by commas. An entry that can be neither would protect nothing, so it
/// stops the start. Hetzner only takes host names as names.
pub fn parse_protected_servers(raw: &str) -> Result<HashSet<String>, McpError> {
    let fits = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '.';
    let mut servers = HashSet::new();
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if !entry.chars().all(fits) {
            return Err(McpError::Config(format!(
                "HETZNER_PROTECTED_SERVERS: {entry:?} is not a server id or name, separate them with commas"
            )));
        }
        servers.insert(entry.to_ascii_lowercase());
    }
    Ok(servers)
}

/// Hetzner Cloud HTTP client supporting read-only GET queries and strictly guarded,
/// JSON-audited write operations (disabled while the server is read-only).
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
        let read_only = mcp_core::read_only::enabled_for_service("hetzner-mcp")?;
        // `var_os`, because `var` reports a value that is not valid text like one that is not set.
        let protected_raw = std::env::var_os("HETZNER_PROTECTED_SERVERS").unwrap_or_default();
        let protected_servers = parse_protected_servers(&protected_raw.to_string_lossy())?;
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

    #[allow(dead_code)]
    pub fn new_for_test(
        base_url: String,
        api_token: &str,
        read_only: bool,
        protected_servers: &[&str],
        audit: AuditLogger,
    ) -> Self {
        let http = build_http_client(None, 10).expect("test http client");
        let protected = parse_protected_servers(&protected_servers.join(","));
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            api_token: api_token.to_string(),
            read_only,
            protected_servers: protected.expect("test list"),
            http,
            audit,
        }
    }

    pub fn is_configured(&self) -> bool {
        !self.api_token.is_empty()
    }

    pub fn has_protected_servers(&self) -> bool {
        !self.protected_servers.is_empty()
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
                "Write operations are disabled while the server is read-only".to_string(),
            ));
        }

        if self.api_token.is_empty() {
            return Err(McpError::Config(
                "HETZNER_API_TOKEN must be configured".to_string(),
            ));
        }

        let url = format!("{}{path}", self.base_url);
        let kind = kind_for_method(&method);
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

        let good = Good {
            empty: Some(json!({ "status": "ok" })),
            text: None,
        };
        send_json("Hetzner API", req, kind, good).await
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
