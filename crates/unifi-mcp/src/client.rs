use async_trait::async_trait;
use mcp_core::audit::AuditLogger;
use mcp_core::error::McpError;
use mcp_core::server::HealthProbe;
use mcp_core::tls::build_http_client;
use reqwest::Method;
use serde_json::Value;

pub const CLOUD_API_BASE: &str = "https://api.ui.com/v1";
const DEFAULT_PROTECTED_KEYWORDS: &[&str] = &[
    "wireguard",
    "vpn",
    "management",
    "mgmt",
    "emergency",
    "lockout",
];

#[derive(Clone)]
pub struct UniFiClient {
    local_base_url: Option<String>,
    local_api_key: Option<String>,
    cloud_base_url: String,
    cloud_api_key: Option<String>,
    default_site_id: Option<String>,
    default_site_ref: String,
    protected_keywords: Vec<String>,
    http_local: reqwest::Client,
    http_cloud: reqwest::Client,
    audit: AuditLogger,
}

impl UniFiClient {
    pub fn from_env() -> Result<Self, McpError> {
        let local_base_url = std::env::var("UNIFI_LOCAL_BASE_URL")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty());
        let local_api_key = std::env::var("UNIFI_LOCAL_API_KEY")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let cloud_api_key = std::env::var("UNIFI_API_KEY")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let default_site_id = std::env::var("UNIFI_DEFAULT_SITE_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let default_site_ref = std::env::var("UNIFI_DEFAULT_SITE_REF")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "default".to_string());

        let protected_keywords = match std::env::var("UNIFI_PROTECTED_POLICY_KEYWORDS") {
            Ok(raw) if !raw.trim().is_empty() => raw
                .split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            _ => DEFAULT_PROTECTED_KEYWORDS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        };

        let fingerprint = std::env::var("UNIFI_TLS_FINGERPRINT").ok();
        let http_local = build_http_client(fingerprint.as_deref(), 20)?;
        let http_cloud = build_http_client(None, 20)?;

        Ok(Self {
            local_base_url,
            local_api_key,
            cloud_base_url: CLOUD_API_BASE.to_string(),
            cloud_api_key,
            default_site_id,
            default_site_ref,
            protected_keywords,
            http_local,
            http_cloud,
            audit: AuditLogger::new("unifi-mcp"),
        })
    }

    #[allow(dead_code)]
    pub fn new_for_test_with_audit(
        local_base_url: String,
        local_api_key: &str,
        audit: AuditLogger,
    ) -> Self {
        let mut client = Self::new_for_test(local_base_url, local_api_key);
        client.audit = audit;
        client
    }

    #[allow(dead_code)]
    pub fn new_for_test(local_base_url: String, local_api_key: &str) -> Self {
        let http = build_http_client(None, 10).expect("test http client");
        Self {
            local_base_url: Some(local_base_url.trim_end_matches('/').to_string()),
            local_api_key: Some(local_api_key.to_string()),
            cloud_base_url: CLOUD_API_BASE.to_string(),
            cloud_api_key: None,
            default_site_id: Some("site-default-001".to_string()),
            default_site_ref: "default".to_string(),
            protected_keywords: DEFAULT_PROTECTED_KEYWORDS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            http_local: http.clone(),
            http_cloud: http,
            audit: AuditLogger::new("unifi-mcp"),
        }
    }

    /// The gateway and Site Manager on one fake upstream.
    #[allow(dead_code)]
    pub fn new_for_test_with_cloud(base_url: String) -> Self {
        let mut client = Self::new_for_test(base_url.clone(), "example-unifi-key");
        client.cloud_base_url = base_url;
        client.cloud_api_key = Some("example-cloud-key".to_string());
        client
    }

    pub fn has_local(&self) -> bool {
        self.local_base_url.is_some() && self.local_api_key.is_some()
    }

    pub fn has_cloud(&self) -> bool {
        self.cloud_api_key.is_some()
    }

    pub fn audit(&self) -> &AuditLogger {
        &self.audit
    }

    pub fn default_site_ref(&self) -> &str {
        &self.default_site_ref
    }

    pub fn is_protected_policy_name(&self, name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        self.protected_keywords.iter().any(|kw| lower.contains(kw))
    }

    pub fn require_local(&self, tool: &str) -> Result<(&str, &str), McpError> {
        match (&self.local_base_url, &self.local_api_key) {
            (Some(base), Some(key)) => Ok((base.as_str(), key.as_str())),
            _ => Err(McpError::Config(format!(
                "{tool} requires local gateway mode (UNIFI_LOCAL_BASE_URL and UNIFI_LOCAL_API_KEY)"
            ))),
        }
    }

    pub async fn local_request(
        &self,
        method: Method,
        path: &str,
        query: Option<&[(String, String)]>,
        json_body: Option<&Value>,
    ) -> Result<Value, McpError> {
        let (base, key) = self.require_local("local_request")?;
        let url = format!("{base}{path}");
        let mut req = self
            .http_local
            .request(method, &url)
            .header("X-API-KEY", key)
            .header("Accept", "application/json");
        if let Some(q) = query {
            req = req.query(q);
        }
        if let Some(body) = json_body {
            req = req.json(body);
        }
        send_json(req).await
    }

    pub async fn cloud_get(
        &self,
        path: &str,
        query: Option<&[(String, String)]>,
    ) -> Result<Value, McpError> {
        let Some(ref key) = self.cloud_api_key else {
            return Err(McpError::Config(
                "UNIFI_API_KEY is not configured for Site Manager cloud requests".to_string(),
            ));
        };
        let url = format!("{}{path}", self.cloud_base_url);
        let mut req = self
            .http_cloud
            .get(&url)
            .header("X-API-KEY", key)
            .header("Accept", "application/json");
        if let Some(q) = query {
            req = req.query(q);
        }
        send_json(req).await
    }

    pub async fn integration_get(
        &self,
        subpath: &str,
        query: Option<&[(String, String)]>,
    ) -> Result<Value, McpError> {
        let full = format!("/proxy/network/integration/v1{subpath}");
        self.local_request(Method::GET, &full, query, None).await
    }

    pub async fn resolve_site_id(&self, site_id: Option<&str>) -> Result<String, McpError> {
        if let Some(s) = site_id.map(str::trim).filter(|s| !s.is_empty()) {
            return Ok(s.to_string());
        }
        if let Some(ref def) = self.default_site_id {
            return Ok(def.clone());
        }
        let sites = self.integration_get("/sites", None).await?;
        let first = sites
            .get("data")
            .and_then(|d| d.as_array())
            .and_then(|arr| arr.first())
            .and_then(|item| item.get("id"))
            .and_then(|id| id.as_str());
        match first {
            Some(id) => Ok(id.to_string()),
            None => Err(McpError::NotFound(
                "No UniFi sites returned by gateway; pass site_id explicitly".to_string(),
            )),
        }
    }
}

/// What to say when no complete answer came. The address of the gateway stays out of it.
fn no_answer(e: reqwest::Error) -> McpError {
    McpError::no_answer("the gateway", &e)
}

async fn send_json(req: reqwest::RequestBuilder) -> Result<Value, McpError> {
    let resp = req.send().await.map_err(no_answer)?;
    let status = resp.status();
    let body = resp.text().await;
    if !status.is_success() {
        let excerpt: String = body.unwrap_or_default().chars().take(240).collect();
        return Err(McpError::Upstream {
            status: status.as_u16(),
            message: if excerpt.is_empty() {
                status.canonical_reason().unwrap_or("error").to_string()
            } else {
                excerpt
            },
        });
    }
    let text = body.map_err(no_answer)?;
    if text.trim().is_empty() {
        return Ok(serde_json::json!({ "ok": true }));
    }
    let answer: Value = serde_json::from_str(&text).map_err(|_| McpError::Upstream {
        status: 502,
        message: "Invalid JSON response from UniFi API".to_string(),
    })?;
    // The older part of the API can say no inside a 200.
    if answer.pointer("/meta/rc").and_then(Value::as_str) == Some("error") {
        return Err(McpError::Upstream {
            status: status.as_u16(),
            message: format!("the gateway refused: {}", answer["meta"]["msg"]),
        });
    }
    Ok(answer)
}

#[async_trait]
impl HealthProbe for UniFiClient {
    async fn check(&self) -> (bool, bool) {
        if self.has_local() {
            let ok = self.integration_get("/info", None).await.is_ok();
            return (true, ok);
        }
        if self.has_cloud() {
            let ok = self.cloud_get("/hosts", None).await.is_ok();
            return (true, ok);
        }
        (false, false)
    }
}
