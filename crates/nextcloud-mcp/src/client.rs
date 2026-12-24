use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use mcp_core::audit::AuditLogger;
use mcp_core::error::McpError;
use mcp_core::project::not_there;
use mcp_core::server::HealthProbe;
use mcp_core::tls::build_http_client;
use mcp_core::upstream::{kind_for_method, send, send_json, short, CallKind, Good};
use quick_xml::events::Event;
use quick_xml::Reader;
use reqwest::Method;
use serde_json::{json, Value};
use urlencoding::{decode_binary, encode};

/// Strictly normalize a Nextcloud WebDAV path and reject any traversal or injection.
pub fn normalize_webdav_path(raw: &str) -> Result<String, McpError> {
    if raw.len() > 1024 {
        return Err(McpError::Validation(
            "path exceeds 1024 characters".to_string(),
        ));
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(McpError::Validation(
            "path must not contain control characters or null bytes".to_string(),
        ));
    }
    if raw.contains('\\') {
        return Err(McpError::Validation(
            "path must not contain backslashes".to_string(),
        ));
    }
    if raw.contains("://") {
        return Err(McpError::Validation(
            "path must not contain a URL scheme".to_string(),
        ));
    }

    if decoded(raw)
        .split('/')
        .any(|part| part == "." || part == "..")
    {
        return Err(McpError::Validation(
            "path traversal segments ('.' or '..') are forbidden".to_string(),
        ));
    }
    // Each part is sent encoded, so `#`, `?`, `%` and a space at the end belong to the name.
    let parts: Vec<&str> = raw.split('/').filter(|part| !part.is_empty()).collect();
    Ok(format!("/{}", parts.join("/")))
}

fn encode_webdav_segments(normalized: &str) -> String {
    if normalized == "/" {
        return String::new();
    }
    normalized
        .trim_start_matches('/')
        .split('/')
        .map(|seg| encode(seg).into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

fn decoded(part: &str) -> String {
    String::from_utf8_lossy(&decode_binary(part.as_bytes())).into_owned()
}

/// `/remote.php/dav/files/alice/a%20b.txt` is `/a b.txt` for the tools.
fn path_of(href: &str) -> Option<String> {
    let (_, files) = href.split_once("/remote.php/dav/files/")?;
    let parts = files.split('/').skip(1).filter(|part| !part.is_empty());
    let parts: Vec<String> = parts.map(decoded).collect();
    Some(format!("/{}", parts.join("/")))
}

/// Parse a WebDAV PROPFIND multistatus XML document into structured JSON entries.
pub fn parse_propfind_xml(xml: &str) -> Result<Vec<Value>, McpError> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut items = Vec::new();
    let mut in_response = false;
    let mut current_tag = String::new();
    let mut href = String::new();
    let mut content_length: Option<u64> = None;
    let mut content_type: Option<String> = None;
    let mut last_modified: Option<String> = None;
    let mut etag: Option<String> = None;
    let mut is_dir = false;
    let mut last_closed = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                if name == "response" {
                    in_response = true;
                    href.clear();
                    content_length = None;
                    content_type = None;
                    last_modified = None;
                    etag = None;
                    is_dir = false;
                } else if in_response {
                    if name == "collection" {
                        is_dir = true;
                    }
                    current_tag = name;
                }
            }
            Ok(Event::Empty(ref e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                if in_response && name == "collection" {
                    is_dir = true;
                }
            }
            Ok(Event::Text(e)) => {
                if !in_response {
                    continue;
                }
                let decoded = e
                    .decode()
                    .map_err(|err| McpError::Internal(format!("XML decode error: {err}")))?;
                let txt = quick_xml::escape::unescape(&decoded)
                    .map_err(|err| McpError::Internal(format!("XML unescape error: {err}")))?
                    .into_owned();
                match current_tag.as_str() {
                    "href" => href = txt,
                    "getcontentlength" => {
                        content_length = txt.parse::<u64>().ok();
                    }
                    "getcontenttype" if !txt.is_empty() => {
                        content_type = Some(txt);
                    }
                    "getlastmodified" if !txt.is_empty() => {
                        last_modified = Some(txt);
                    }
                    "getetag" if !txt.is_empty() => {
                        etag = Some(txt.trim_matches('"').to_string());
                    }
                    _ => {}
                }
            }
            Ok(Event::End(ref e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                if name == "response" && in_response {
                    let trimmed = href.trim_end_matches('/');
                    items.push(json!({
                        "path": path_of(&href),
                        "href": href,
                        "name": trimmed.rsplit('/').next().map(decoded),
                        "is_dir": is_dir,
                        "content_length": content_length,
                        "content_type": content_type,
                        "last_modified": last_modified,
                        "etag": etag,
                    }));
                    in_response = false;
                }
                current_tag.clear();
                last_closed = name;
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(McpError::Internal(format!(
                    "Failed to parse WebDAV XML response: {err}"
                )));
            }
            _ => {}
        }
    }
    // A list of files has at least the folder itself, and without its last tag it was cut off.
    if last_closed != "multistatus" || items.is_empty() {
        return Err(not_there("complete list of files"));
    }
    Ok(items)
}

#[derive(Clone)]
pub struct NextcloudClient {
    http: reqwest::Client,
    base_url: String,
    username: String,
    auth_header: String,
    audit: AuditLogger,
}

impl NextcloudClient {
    pub fn from_env() -> Result<Self, McpError> {
        let base_url = std::env::var("NEXTCLOUD_BASE_URL")
            .unwrap_or_default()
            .trim()
            .trim_end_matches('/')
            .to_string();
        if base_url.is_empty() {
            return Err(McpError::Config(
                "NEXTCLOUD_BASE_URL is required".to_string(),
            ));
        }
        let username = std::env::var("NEXTCLOUD_USERNAME")
            .unwrap_or_default()
            .trim()
            .to_string();
        if username.is_empty() {
            return Err(McpError::Config(
                "NEXTCLOUD_USERNAME is required".to_string(),
            ));
        }
        let app_password = std::env::var("NEXTCLOUD_APP_PASSWORD")
            .unwrap_or_default()
            .trim()
            .to_string();
        if app_password.is_empty() {
            return Err(McpError::Config(
                "NEXTCLOUD_APP_PASSWORD is required".to_string(),
            ));
        }
        let tls_fp = std::env::var("NEXTCLOUD_TLS_FINGERPRINT").ok();
        let timeout_secs: u64 = std::env::var("NEXTCLOUD_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(15)
            .clamp(2, 60);

        let http = build_http_client(tls_fp.as_deref(), timeout_secs)?;
        let auth_header = format!("Basic {}", B64.encode(format!("{username}:{app_password}")));
        Ok(Self {
            http,
            base_url,
            username,
            auth_header,
            audit: AuditLogger::new("nextcloud-mcp"),
        })
    }

    #[allow(dead_code)]
    pub fn new_for_test(base_url: String, username: &str) -> Self {
        let http = build_http_client(None, 10).expect("test http client");
        let auth_header = String::from("Basic dGVzdDp0ZXN0");
        Self {
            http,
            base_url: base_url.trim_end_matches('/').to_string(),
            username: username.to_string(),
            auth_header,
            audit: AuditLogger::new("nextcloud-mcp"),
        }
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn audit(&self) -> &AuditLogger {
        &self.audit
    }

    pub fn webdav_url(&self, normalized_path: &str) -> String {
        let user_enc = encode(&self.username);
        let suffix = encode_webdav_segments(normalized_path);
        if suffix.is_empty() {
            format!("{}/remote.php/dav/files/{user_enc}/", self.base_url)
        } else {
            format!("{}/remote.php/dav/files/{user_enc}/{suffix}", self.base_url)
        }
    }

    pub async fn get_status(&self) -> Result<Value, McpError> {
        let url = format!("{}/status.php", self.base_url);
        let req = self.http.get(&url).header("Accept", "application/json");
        send_json("Nextcloud", req, CallKind::Read, Good::default()).await
    }

    pub async fn ocs_request(
        &self,
        method: Method,
        path: &str,
        query: &[(String, String)],
        form: Option<&[(String, String)]>,
    ) -> Result<Value, McpError> {
        let url = format!("{}{path}", self.base_url);
        let mut all_query = query.to_vec();
        all_query.push(("format".to_string(), "json".to_string()));

        let kind = kind_for_method(&method);
        let mut req = self
            .http
            .request(method, &url)
            .header("Authorization", &self.auth_header)
            .header("OCS-APIRequest", "true")
            .header("Accept", "application/json")
            .query(&all_query);

        if let Some(fields) = form {
            req = req.form(fields);
        }

        let raw = send_json("Nextcloud", req, kind, Good::default()).await?;
        let meta = &raw["ocs"]["meta"];
        let error = match meta["status"].as_str() {
            Some("ok") => return Ok(raw),
            // `ocs/v1.php` says no inside HTTP 200, sometimes with nothing but a code.
            Some(_) => McpError::Upstream {
                status: 200,
                message: format!("Nextcloud refused: {meta}"),
            },
            None => not_there("OCS status"),
        };
        Err(match kind {
            CallKind::Read => error,
            CallKind::Write => error.after_write(),
        })
    }

    pub async fn propfind(&self, normalized_path: &str, depth: u8) -> Result<Vec<Value>, McpError> {
        let url = self.webdav_url(normalized_path);
        let method = Method::from_bytes(b"PROPFIND")
            .map_err(|e| McpError::Internal(format!("Invalid WebDAV method: {e}")))?;
        let body = r#"<?xml version="1.0" encoding="UTF-8"?>
<d:propfind xmlns:d="DAV:">
  <d:prop>
    <d:getlastmodified/>
    <d:getcontentlength/>
    <d:getcontenttype/>
    <d:getetag/>
    <d:resourcetype/>
  </d:prop>
</d:propfind>"#;

        let req = self
            .http
            .request(method, &url)
            .header("Authorization", &self.auth_header)
            .header("Depth", depth.to_string())
            .header("Content-Type", "application/xml; charset=utf-8")
            .body(body);
        let answer = send("Nextcloud", req, CallKind::Read).await?;
        parse_propfind_xml(&answer.success(short).await?.body().await?)
    }

    pub async fn mkcol(&self, normalized_path: &str) -> Result<u16, McpError> {
        if normalized_path == "/" {
            return Err(McpError::Validation(
                "cannot create root directory '/'".to_string(),
            ));
        }
        let url = self.webdav_url(normalized_path);
        let method = Method::from_bytes(b"MKCOL")
            .map_err(|e| McpError::Internal(format!("Invalid WebDAV method: {e}")))?;
        let req = self
            .http
            .request(method, &url)
            .header("Authorization", &self.auth_header);
        status_of_write(req).await
    }

    pub async fn move_path(
        &self,
        source_normalized: &str,
        dest_normalized: &str,
        overwrite: bool,
    ) -> Result<u16, McpError> {
        if source_normalized == "/" || dest_normalized == "/" {
            return Err(McpError::Validation(
                "source_path and destination_path cannot be root '/'".to_string(),
            ));
        }
        if source_normalized == dest_normalized {
            return Err(McpError::Validation(
                "source_path and destination_path must differ".to_string(),
            ));
        }
        let src_url = self.webdav_url(source_normalized);
        let dst_url = self.webdav_url(dest_normalized);
        let method = Method::from_bytes(b"MOVE")
            .map_err(|e| McpError::Internal(format!("Invalid WebDAV method: {e}")))?;
        let req = self
            .http
            .request(method, &src_url)
            .header("Authorization", &self.auth_header)
            .header("Destination", dst_url)
            .header("Overwrite", if overwrite { "T" } else { "F" });
        status_of_write(req).await
    }
}

/// WebDAV says with the status alone that it is done.
async fn status_of_write(req: reqwest::RequestBuilder) -> Result<u16, McpError> {
    let answer = send("Nextcloud", req, CallKind::Write).await?;
    let answer = answer.success(short).await?;
    let status = answer.status();
    let good = Good {
        empty: Some(Value::Null),
        text: Some("text"),
    };
    answer.json(good).await?;
    Ok(status)
}

#[async_trait]
impl HealthProbe for NextcloudClient {
    async fn check(&self) -> (bool, bool) {
        let ok = self.get_status().await.is_ok();
        (true, ok)
    }
}
