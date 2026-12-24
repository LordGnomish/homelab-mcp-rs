use async_trait::async_trait;
use mcp_core::audit::AuditLogger;
use mcp_core::error::McpError;
use mcp_core::server::HealthProbe;
use mcp_core::tls::build_http_client;
use reqwest::Method;
use serde_json::Value;

#[derive(Clone)]
pub struct PaperlessClient {
    http: reqwest::Client,
    base_url: String,
    api_token: String,
    audit: AuditLogger,
}

impl PaperlessClient {
    pub fn from_env() -> Result<Self, McpError> {
        let base_url = std::env::var("PAPERLESS_BASE_URL")
            .unwrap_or_default()
            .trim()
            .trim_end_matches('/')
            .to_string();
        if base_url.is_empty() {
            return Err(McpError::Config(
                "PAPERLESS_BASE_URL is required".to_string(),
            ));
        }
        let api_token = std::env::var("PAPERLESS_API_TOKEN")
            .unwrap_or_default()
            .trim()
            .to_string();
        if api_token.is_empty() {
            return Err(McpError::Config(
                "PAPERLESS_API_TOKEN is required".to_string(),
            ));
        }
        let tls_fp = std::env::var("PAPERLESS_TLS_FINGERPRINT").ok();
        let timeout_secs: u64 = std::env::var("PAPERLESS_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(15)
            .clamp(2, 60);

        let http = build_http_client(tls_fp.as_deref(), timeout_secs)?;
        Ok(Self {
            http,
            base_url,
            api_token,
            audit: AuditLogger::new("paperless-mcp"),
        })
    }

    #[allow(dead_code)]
    pub fn new_for_test(base_url: String, api_token: &str) -> Self {
        let http = build_http_client(None, 10).expect("test http client");
        Self {
            http,
            base_url: base_url.trim_end_matches('/').to_string(),
            api_token: api_token.to_string(),
            audit: AuditLogger::new("paperless-mcp"),
        }
    }

    pub fn audit(&self) -> &AuditLogger {
        &self.audit
    }

    pub async fn request(
        &self,
        method: Method,
        path: &str,
        query: &[(String, String)],
        body: Option<&Value>,
    ) -> Result<Value, McpError> {
        let url = format!("{}{path}", self.base_url);
        let kind = mcp_core::upstream::kind_for_method(&method);
        let mut req = self
            .http
            .request(method, &url)
            .header("Authorization", format!("Token {}", self.api_token))
            .header("Accept", "application/json")
            .query(query);

        if let Some(payload) = body {
            req = req.json(payload);
        }

        Self::finish(req, kind).await
    }

    async fn finish(
        req: reqwest::RequestBuilder,
        kind: mcp_core::upstream::CallKind,
    ) -> Result<Value, McpError> {
        let answer = mcp_core::upstream::send(req, kind).await?;
        if !answer.success() {
            return Err(mcp_core::upstream::status_error(&answer));
        }
        mcp_core::upstream::parse_json(&answer, kind, Value::Null)
    }
}

#[async_trait]
impl HealthProbe for PaperlessClient {
    async fn check(&self) -> (bool, bool) {
        let url = format!("{}/api/statistics/", self.base_url);
        let req = self
            .http
            .get(&url)
            .header("Authorization", format!("Token {}", self.api_token))
            .header("Accept", "application/json");
        let ok = Self::finish(req, mcp_core::upstream::CallKind::Health)
            .await
            .is_ok();
        (true, ok)
    }
}
