use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use mcp_core::audit::AuditLogger;
use mcp_core::error::McpError;
use mcp_core::server::HealthProbe;
use mcp_core::tls::build_http_client;
use reqwest::Method;
use serde_json::Value;

#[derive(Clone)]
pub struct AdGuardClient {
    http: reqwest::Client,
    base_url: String,
    auth_header: String,
    audit: AuditLogger,
}

impl AdGuardClient {
    pub fn from_env() -> Result<Self, McpError> {
        let base_url = std::env::var("ADGUARD_BASE_URL")
            .unwrap_or_default()
            .trim()
            .trim_end_matches('/')
            .to_string();
        if base_url.is_empty() {
            return Err(McpError::Config("ADGUARD_BASE_URL is required".to_string()));
        }
        let username = std::env::var("ADGUARD_USERNAME")
            .unwrap_or_default()
            .trim()
            .to_string();
        if username.is_empty() {
            return Err(McpError::Config("ADGUARD_USERNAME is required".to_string()));
        }
        let password = std::env::var("ADGUARD_PASSWORD")
            .unwrap_or_default()
            .trim()
            .to_string();
        if password.is_empty() {
            return Err(McpError::Config("ADGUARD_PASSWORD is required".to_string()));
        }
        let tls_fp = std::env::var("ADGUARD_TLS_FINGERPRINT").ok();
        let timeout_secs: u64 = std::env::var("ADGUARD_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(10)
            .clamp(2, 60);

        let http = build_http_client(tls_fp.as_deref(), timeout_secs)?;
        let auth_header = format!("Basic {}", B64.encode(format!("{username}:{password}")));
        Ok(Self {
            http,
            base_url,
            auth_header,
            audit: AuditLogger::new("adguard-mcp"),
        })
    }

    #[allow(dead_code)]
    pub fn new_for_test(base_url: String) -> Self {
        let http = build_http_client(None, 10).expect("test http client");
        let auth_header = String::from("Basic dGVzdDp0ZXN0");
        Self {
            http,
            base_url: base_url.trim_end_matches('/').to_string(),
            auth_header,
            audit: AuditLogger::new("adguard-mcp"),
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
        let mut req = self
            .http
            .request(method, &url)
            .header("Authorization", &self.auth_header)
            .header("Accept", "application/json")
            .query(query);

        if let Some(payload) = body {
            req = req.json(payload);
        }

        let resp = req.send().await.map_err(|e| McpError::Upstream {
            status: 502,
            message: format!("AdGuard Home request failed: {e}"),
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
        if text.trim().is_empty() {
            return Ok(serde_json::json!({ "ok": true }));
        }
        if text.trim_start().starts_with('<') {
            return Err(McpError::Upstream {
                status: 502,
                message: format!("AdGuard Home {path} answered with a web page, not with data"),
            });
        }
        serde_json::from_str(&text)
            .or_else(|_| Ok(serde_json::json!({ "ok": true, "raw": text.trim() })))
    }
}

#[async_trait]
impl HealthProbe for AdGuardClient {
    async fn check(&self) -> (bool, bool) {
        let ok = self
            .request(Method::GET, "/control/status", &[], None)
            .await
            .is_ok();
        (true, ok)
    }
}
