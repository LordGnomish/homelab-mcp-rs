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
use urlencoding::{decode, encode};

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
    if raw.contains('?') || raw.contains('#') {
        return Err(McpError::Validation(
            "path must not contain query or fragment delimiters".to_string(),
        ));
    }

    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return Ok("/".to_string());
    }

    let mut clean_segments = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(McpError::Validation(
                "path traversal segments ('.' or '..') are forbidden".to_string(),
            ));
        }
        if seg.contains("%2e") || seg.contains("%2E") || seg.contains("%2f") || seg.contains("%2F")
        {
            return Err(McpError::Validation(
                "percent-encoded traversal sequences are forbidden".to_string(),
            ));
        }
        clean_segments.push(seg);
    }

    if clean_segments.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", clean_segments.join("/")))
    }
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

fn decode_segment(seg: &str) -> String {
    decode(seg)
        .map(|decoded| decoded.into_owned())
        .unwrap_or_else(|_| seg.to_string())
}

/// Decode each path segment of a WebDAV href. `%2F` stays inside its segment.
pub fn decode_dav_href(href: &str) -> String {
    let path = href
        .split_once("://")
        .and_then(|(_, rest)| rest.find('/').map(|i| &rest[i..]))
        .unwrap_or(href);
    let trailing = path.ends_with('/');
    let decoded = path
        .split('/')
        .map(decode_segment)
        .collect::<Vec<_>>()
        .join("/");
    if trailing && !decoded.ends_with('/') {
        format!("{decoded}/")
    } else {
        decoded
    }
}

/// The path under the user's files root, decoded, or `None` if the href is not a files href.
pub fn dav_user_path(href: &str) -> Option<String> {
    let decoded = decode_dav_href(href);
    let marker = "/remote.php/dav/files/";
    let rest = decoded.split_once(marker)?.1;
    let after_user = rest.split_once('/').map(|(_, path)| path).unwrap_or("");
    let trimmed = after_user.trim_matches('/');
    if trimmed.is_empty() {
        Some("/".to_string())
    } else {
        Some(format!("/{trimmed}"))
    }
}

/// Drop the listed folder itself from a Depth: 1 PROPFIND result.
pub fn without_listed_folder(entries: Vec<Value>, listed_path: &str) -> Vec<Value> {
    entries
        .into_iter()
        .filter(|entry| {
            let href = entry.get("href").and_then(Value::as_str).unwrap_or("");
            dav_user_path(href).as_deref() != Some(listed_path)
        })
        .collect()
}

fn ocs_statuscode(meta: &Value) -> Option<i64> {
    match meta.get("statuscode") {
        Some(Value::Number(n)) => n.as_i64(),
        Some(Value::String(s)) => s.parse().ok(),
        _ => None,
    }
}

/// An OCS answer is good only when its own status says so. HTTP 200 is not enough.
pub fn check_ocs_status(raw: &Value, kind: CallKind) -> Result<(), McpError> {
    let Some(meta) = raw.pointer("/ocs/meta") else {
        return Err(ocs_failure(
            kind,
            502,
            "Nextcloud answered without an OCS status",
        ));
    };
    let code = ocs_statuscode(meta);
    let status_ok = meta
        .get("status")
        .and_then(Value::as_str)
        .map(|status| status.eq_ignore_ascii_case("ok"))
        .unwrap_or(true);
    if matches!(code, Some(100 | 200)) && status_ok {
        return Ok(());
    }
    let status = match code {
        Some(code) if (400..=599).contains(&code) => code as u16,
        _ => 200,
    };
    let message = meta
        .get("message")
        .and_then(Value::as_str)
        .map(short)
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| "OCS status is not ok".to_string());
    Err(ocs_failure(kind, status, &message))
}

fn ocs_failure(kind: CallKind, status: u16, message: &str) -> McpError {
    let error = McpError::Upstream {
        status,
        message: format!("Nextcloud {message}"),
    };
    match kind {
        CallKind::Write => error.after_write(),
        CallKind::Read => error,
    }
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
                    let href = decode_dav_href(&href);
                    let trimmed = href.trim_end_matches('/');
                    let display_name = trimmed.rsplit('/').next().unwrap_or("").to_string();
                    items.push(json!({
                        "href": href,
                        "name": display_name,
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

    #[allow(dead_code)]
    pub fn new_for_test_with_audit(base_url: String, username: &str, audit: AuditLogger) -> Self {
        let mut client = Self::new_for_test(base_url, username);
        client.audit = audit;
        client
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
        check_ocs_status(&raw, kind)?;
        Ok(raw)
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
