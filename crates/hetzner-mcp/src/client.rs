use async_trait::async_trait;
use mcp_core::error::McpError;
use mcp_core::server::HealthProbe;
use mcp_core::tls::build_http_client;
use serde_json::Value;

pub const DEFAULT_HETZNER_API_BASE: &str = "https://api.hetzner.cloud/v1";

/// Strictly read-only Hetzner Cloud HTTP client.
/// By design, this client ONLY exposes `get()`; no mutating HTTP methods exist.
#[derive(Clone)]
pub struct HetznerReadOnlyClient {
    base_url: String,
    api_token: String,
    http: reqwest::Client,
}

impl HetznerReadOnlyClient {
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
        let http = build_http_client(None, 20)?;
        Ok(Self {
            base_url,
            api_token,
            http,
        })
    }

    #[cfg(test)]
    pub fn new_for_test(base_url: String, api_token: &str) -> Self {
        let http = build_http_client(None, 10).expect("test http client");
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            api_token: api_token.to_string(),
            http,
        }
    }

    pub fn is_configured(&self) -> bool {
        !self.api_token.is_empty()
    }

    /// Perform a strictly read-only HTTP GET against the Hetzner Cloud API.
    pub async fn get(
        &self,
        path: &str,
        query: Option<&[(String, String)]>,
    ) -> Result<Value, McpError> {
        if self.api_token.is_empty() {
            return Err(McpError::Config(
                "HETZNER_API_TOKEN must be configured".to_string(),
            ));
        }

        let url = format!("{}{path}", self.base_url);
        let mut req = self
            .http
            .get(&url)
            .bearer_auth(&self.api_token)
            .header("Accept", "application/json");

        if let Some(q) = query {
            req = req.query(q);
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

        serde_json::from_str(&text).map_err(|_| McpError::Upstream {
            status: 502,
            message: "Invalid JSON response from Hetzner Cloud API".to_string(),
        })
    }
}

#[async_trait]
impl HealthProbe for HetznerReadOnlyClient {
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
