use async_trait::async_trait;
use mcp_core::audit::AuditLogger;
use mcp_core::error::McpError;
use mcp_core::server::HealthProbe;
use mcp_core::tls::build_http_client;
use mcp_core::upstream::{kind_for_method, send_json, CallKind, Good};
use reqwest::Method;
use serde_json::Value;

use crate::version::{parse_server_version, require_supported};

#[derive(Clone)]
pub struct ImmichClient {
    http: reqwest::Client,
    base_url: String,
    api_key: String,
    audit: AuditLogger,
}

impl ImmichClient {
    pub fn from_env() -> Result<Self, McpError> {
        let base_url = std::env::var("IMMICH_BASE_URL")
            .unwrap_or_default()
            .trim()
            .trim_end_matches('/')
            .to_string();
        if base_url.is_empty() {
            return Err(McpError::Config("IMMICH_BASE_URL is required".to_string()));
        }
        let api_key = std::env::var("IMMICH_API_KEY")
            .unwrap_or_default()
            .trim()
            .to_string();
        if api_key.is_empty() {
            return Err(McpError::Config("IMMICH_API_KEY is required".to_string()));
        }
        let tls_fp = std::env::var("IMMICH_TLS_FINGERPRINT").ok();
        let timeout_secs: u64 = std::env::var("IMMICH_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(15)
            .clamp(2, 60);

        let http = build_http_client(tls_fp.as_deref(), timeout_secs)?;
        Ok(Self {
            http,
            base_url,
            api_key,
            audit: AuditLogger::new("immich-mcp"),
        })
    }

    #[allow(dead_code)]
    pub fn new_for_test(base_url: String, api_key: &str) -> Self {
        let http = build_http_client(None, 10).expect("test http client");
        Self {
            http,
            base_url: base_url.trim_end_matches('/').to_string(),
            api_key: api_key.to_string(),
            audit: AuditLogger::new("immich-mcp"),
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
        let kind = match path.starts_with("/api/search/") {
            true => CallKind::Read,
            false => kind_for_method(&method),
        };
        let mut req = self
            .http
            .request(method, &url)
            .header("x-api-key", &self.api_key)
            .header("Accept", "application/json")
            .query(query);

        if let Some(payload) = body {
            req = req.json(payload);
        }

        let good = Good {
            empty: Some(Value::Null),
            text: None,
        };
        send_json("Immich", req, kind, good).await
    }

    /// Reads the Immich version and refuses a release this server is not written for.
    pub async fn require_supported_version(&self) -> Result<(), McpError> {
        let raw = self
            .request(Method::GET, "/api/server/version", &[], None)
            .await
            .map_err(|_| McpError::Config("The Immich version could not be read".to_string()))?;
        let (major, minor, patch) = parse_server_version(&raw)?;
        require_supported(major, minor, patch)
    }

    /// Same check as [`Self::require_supported_version`], for the synchronous start of the program.
    pub fn require_supported_version_at_start(&self) -> Result<(), McpError> {
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                tokio::task::block_in_place(|| handle.block_on(self.require_supported_version()))
            }
            Err(_) => {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| McpError::Internal(e.to_string()))?;
                runtime.block_on(self.require_supported_version())
            }
        }
    }
}

#[async_trait]
impl HealthProbe for ImmichClient {
    async fn check(&self) -> (bool, bool) {
        let ok = self
            .request(Method::GET, "/api/server/ping", &[], None)
            .await
            .is_ok();
        (true, ok)
    }
}
