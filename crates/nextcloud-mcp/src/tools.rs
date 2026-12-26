use std::sync::Arc;

use async_trait::async_trait;
use mcp_core::args::{opt_bool_or, opt_i64, opt_str, req_str};
use mcp_core::audit::{old_value, only_length};
use mcp_core::error::McpError;
use mcp_core::project::{project, project_named_list, REDACTED};
use mcp_core::protocol::{ToolAnnotations, ToolDefinition, ToolHandler, ToolRegistry};
use mcp_core::validate::{rfc3339_to_utc, validate_no_control_chars, validate_positive_i64};
use reqwest::Method;
use serde_json::{json, Value};
use urlencoding::encode;

use crate::client::{normalize_webdav_path, NextcloudClient};

fn project_ocs(raw: Value, data_fields: &[&str]) -> Value {
    let meta = ["ocs.meta.{status,statuscode,message,totalitems,itemsperpage}"];
    project_named_list(raw, "ocs.data", data_fields, &meta)
}

/// `protected` says whether a link has a password. A link has no receiver, so `share_with` is empty.
fn describe_links(mut raw: Value) -> Value {
    let shares = match &mut raw["ocs"]["data"] {
        Value::Array(shares) => shares.as_mut_slice(),
        // A new one comes alone.
        share => std::slice::from_mut(share),
    };
    for share in shares {
        if share.get("password").is_some() {
            share["protected"] = json!(share["password"].as_str().is_some_and(|p| !p.is_empty()));
        }
        if share["share_type"] == 3 {
            share["share_with"] = Value::Null;
        }
    }
    raw
}

/// Nextcloud turns 31 February into 3 March, so only a day of the calendar passes.
fn validate_date(raw: &str) -> Result<String, McpError> {
    let date = raw.trim();
    match rfc3339_to_utc(&format!("{date}T00:00:00Z")) {
        Some(_) => Ok(date.to_string()),
        None => Err(McpError::Validation(
            "'expire_date' must be a day of the calendar as YYYY-MM-DD".to_string(),
        )),
    }
}

// 1. status
struct StatusTool(Arc<NextcloudClient>);

#[async_trait]
impl ToolHandler for StatusTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "status".to_string(),
            description: "Fetch Nextcloud /status.php health, version, and maintenance state."
                .to_string(),
            input_schema: json!({ "type": "object", "properties": {} }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, _args: Value) -> Result<Value, McpError> {
        let raw = self.0.get_status().await?;
        Ok(project(
            raw,
            &[
                "installed",
                "maintenance",
                "needsDbUpgrade",
                "version",
                "versionstring",
                "edition",
                "productname",
                "extendedSupport",
            ],
        ))
    }
}

// 2. server_info
struct ServerInfoTool(Arc<NextcloudClient>);

#[async_trait]
impl ToolHandler for ServerInfoTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "server_info".to_string(),
            description: "Fetch Nextcloud OCS serverinfo metrics (system, storage, active users)."
                .to_string(),
            input_schema: json!({ "type": "object", "properties": {} }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, _args: Value) -> Result<Value, McpError> {
        let raw = self
            .0
            .ocs_request(
                Method::GET,
                "/ocs/v2.php/apps/serverinfo/api/v1/info",
                &[],
                None,
            )
            .await?;
        Ok(project_ocs(
            raw,
            &[
                "nextcloud.{system,storage,shares}.*",
                "nextcloud.system.{apps,update}.*",
                "nextcloud.system.apps.app_updates.*",
                "server.webserver",
                "server.{php,database}.*",
                "activeUsers.*",
            ],
        ))
    }
}

// 3. list_files
struct ListFilesTool(Arc<NextcloudClient>);

#[async_trait]
impl ToolHandler for ListFilesTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_files".to_string(),
            description: "List files and folders in a Nextcloud folder. The path of an entry works as it is in every other tool."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Directory path, e.g. '/' or '/Documents'" }
                }
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let raw_path = opt_str(&args, "path")?.unwrap_or("/");
        let path = normalize_webdav_path(raw_path)?;
        let mut entries = self.0.propfind(&path, 1).await?;
        // The folder itself is in the answer too. A file is all there is, so it stays.
        entries.retain(|entry| entry["path"] != path || entry["is_dir"] == false);
        Ok(Value::from_iter([
            ("path", Value::from(path)),
            ("count", entries.len().into()),
            ("entries", entries.into()),
        ]))
    }
}

// 4. search_files
struct SearchFilesTool(Arc<NextcloudClient>);

#[async_trait]
impl ToolHandler for SearchFilesTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "search_files".to_string(),
            description: "Search files via Nextcloud OCS unified files search provider."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "term": { "type": "string", "description": "Search term" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
                },
                "required": ["term"]
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let term = validate_no_control_chars(req_str(&args, "term")?, "term", 128)?;
        if term.trim().is_empty() {
            return Err(McpError::Validation("term must not be empty".to_string()));
        }
        let limit = opt_i64(&args, "limit")?.unwrap_or(25).clamp(1, 100);
        let raw = self
            .0
            .ocs_request(
                Method::GET,
                "/ocs/v2.php/search/providers/files/search",
                &[
                    ("term".to_string(), term),
                    ("limit".to_string(), limit.to_string()),
                ],
                None,
            )
            .await?;
        Ok(project_ocs(
            raw,
            &[
                "name",
                "isPaginated",
                "cursor",
                "entries.{title,subline,resourceUrl,icon,rounded}",
                "entries.attributes.{fileId,path}",
            ],
        ))
    }
}

// 5. get_file_metadata
struct GetFileMetadataTool(Arc<NextcloudClient>);

#[async_trait]
impl ToolHandler for GetFileMetadataTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_file_metadata".to_string(),
            description:
                "Fetch WebDAV metadata (size, type, etag, last modified) for a single path."
                    .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" }
                },
                "required": ["path"]
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let path = normalize_webdav_path(req_str(&args, "path")?)?;
        let entries = self.0.propfind(&path, 0).await?;
        let item = entries.into_iter().next().unwrap_or(Value::Null);
        Ok(json!({ "path": path, "metadata": item }))
    }
}

// 6. list_shares
struct ListSharesTool(Arc<NextcloudClient>);

#[async_trait]
impl ToolHandler for ListSharesTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_shares".to_string(),
            description: "List Nextcloud OCS shares, optionally filtered by path.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "reshares": { "type": "boolean" },
                    "subfiles": { "type": "boolean" }
                }
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let mut query = Vec::new();
        if let Some(p) = opt_str(&args, "path")? {
            query.push(("path".to_string(), normalize_webdav_path(p)?));
        }
        if opt_bool_or(&args, "reshares", false)? {
            query.push(("reshares".to_string(), "true".to_string()));
        }
        if opt_bool_or(&args, "subfiles", false)? {
            query.push(("subfiles".to_string(), "true".to_string()));
        }
        let raw = self
            .0
            .ocs_request(
                Method::GET,
                "/ocs/v2.php/apps/files_sharing/api/v1/shares",
                &query,
                None,
            )
            .await?;
        Ok(project_ocs(
            describe_links(raw),
            &[
                "id",
                "share_type",
                "uid_owner",
                "displayname_owner",
                "permissions",
                "stime",
                "expiration",
                "uid_file_owner",
                "path",
                "item_type",
                "mimetype",
                "storage_id",
                "file_source",
                "file_target",
                "share_with",
                "share_with_displayname",
                "protected",
                "note",
                "label",
                "mail_send",
                "hide_download",
            ],
        ))
    }
}

// 7. list_apps
struct ListAppsTool(Arc<NextcloudClient>);

#[async_trait]
impl ToolHandler for ListAppsTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_apps".to_string(),
            description: "List Nextcloud apps (all, enabled, or disabled).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "filter": { "type": "string", "enum": ["enabled", "disabled"] }
                }
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let mut query = Vec::new();
        if let Some(filter) = opt_str(&args, "filter")? {
            if filter != "enabled" && filter != "disabled" {
                return Err(McpError::Validation(
                    "filter must be 'enabled' or 'disabled'".to_string(),
                ));
            }
            query.push(("filter".to_string(), filter.to_string()));
        }
        let raw = self
            .0
            .ocs_request(Method::GET, "/ocs/v1.php/cloud/apps", &query, None)
            .await?;
        Ok(project_ocs(raw, &["apps"]))
    }
}

// 8. list_users
struct ListUsersTool(Arc<NextcloudClient>);

#[async_trait]
impl ToolHandler for ListUsersTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_users".to_string(),
            description:
                "List Nextcloud users via OCS provisioning API (requires admin privileges)."
                    .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "search": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200 },
                    "offset": { "type": "integer", "minimum": 0, "maximum": 100000 }
                }
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let mut query = Vec::new();
        if let Some(s) = opt_str(&args, "search")? {
            query.push((
                "search".to_string(),
                validate_no_control_chars(s, "search", 128)?,
            ));
        }
        if let Some(limit) = opt_i64(&args, "limit")? {
            if !(1..=200).contains(&limit) {
                return Err(McpError::Validation("limit must be 1..=200".to_string()));
            }
            query.push(("limit".to_string(), limit.to_string()));
        }
        if let Some(offset) = opt_i64(&args, "offset")? {
            if !(0..=100_000).contains(&offset) {
                return Err(McpError::Validation(
                    "offset must be 0..=100000".to_string(),
                ));
            }
            query.push(("offset".to_string(), offset.to_string()));
        }
        let raw = self
            .0
            .ocs_request(Method::GET, "/ocs/v1.php/cloud/users", &query, None)
            .await?;
        Ok(project_ocs(raw, &["users"]))
    }
}

// 9. get_quota
struct GetQuotaTool(Arc<NextcloudClient>);

#[async_trait]
impl ToolHandler for GetQuotaTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_quota".to_string(),
            description: "Fetch storage quota and account summary for a Nextcloud user (defaults to current user)."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "user_id": { "type": "string" }
                }
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let user = match opt_str(&args, "user_id")? {
            Some(u) if !u.trim().is_empty() => validate_no_control_chars(u.trim(), "user_id", 128)?,
            _ => self.0.username().to_string(),
        };
        if user.contains('/') || user.contains("..") {
            return Err(McpError::Validation(
                "user_id must not contain path separators".to_string(),
            ));
        }
        let path = format!("/ocs/v1.php/cloud/users/{}", encode(&user));
        let raw = self.0.ocs_request(Method::GET, &path, &[], None).await?;
        Ok(project_ocs(
            raw,
            &[
                "id",
                "enabled",
                "email",
                "displayname",
                "quota.{free,used,total,relative,quota}",
                "groups",
                "language",
                "locale",
                "backend",
                "lastLogin",
            ],
        ))
    }
}

// 10. create_folder (write, idempotent)
struct CreateFolderTool(Arc<NextcloudClient>);

#[async_trait]
impl ToolHandler for CreateFolderTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "create_folder".to_string(),
            description: "Create a folder via Nextcloud WebDAV MKCOL with strict path validation."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Folder path to create, e.g. '/Projects/2026'" }
                },
                "required": ["path"]
            }),
            annotations: ToolAnnotations::write_idempotent(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let path = normalize_webdav_path(req_str(&args, "path")?)?;
        let change = json!({ "old": Value::Null, "new": { "path": path } });
        let ticket = self
            .0
            .audit()
            .intent("create_folder", &path, "webdav_mkcol", change)
            .await?;
        let res = self.0.mkcol(&path).await;
        ticket
            .done(&res, json!({ "status": res.as_ref().ok() }))
            .await;
        res.map(|status| json!({ "created": true, "path": path, "status": status }))
    }
}

// 11. create_share (write, control)
struct CreateShareTool(Arc<NextcloudClient>);

#[async_trait]
impl ToolHandler for CreateShareTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "create_share".to_string(),
            description: "Create a Nextcloud public-link share (share_type=3). Shares that notify a person or a group are refused. A public link needs confirm_public_link=true and an expiry date or a password. It is read-only unless permissions are given. The confirm stops slips; it is not an approval by the owner. The answer shows the link as Nextcloud has made it."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "share_type": { "type": "integer", "enum": [0, 1, 3, 4], "description": "3, a public link. The others notify somebody and are refused." },
                    "share_with": { "type": "string", "description": "Refused, a public link has no receiver." },
                    "permissions": { "type": "integer", "minimum": 1, "maximum": 31, "description": "1 read, 2 change, 4 upload, 8 delete, 16 share on, added up. Default 1, others only when asked. Nextcloud can add 16." },
                    "expire_date": { "type": "string", "description": "The last day, YYYY-MM-DD. Required unless a password is set." },
                    "password": { "type": "string", "description": "Required unless expire_date is set. No tool shows it again, so tell the owner." },
                    "confirm_public_link": { "type": "boolean", "default": false, "description": "Must be true to create a public link. Not an approval by the owner." },
                    "note": { "type": "string" }
                },
                "required": ["path", "share_type"]
            }),
            annotations: ToolAnnotations::control(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let path = normalize_webdav_path(req_str(&args, "path")?)?;
        let share_type = opt_i64(&args, "share_type")?
            .ok_or_else(|| McpError::Validation("share_type is required".to_string()))?;
        let refuse = |action: &str, why: &str| {
            let err = McpError::Forbidden(format!("create_share {why}"));
            let details = json!({ "share_type": share_type, "error": err.to_string() });
            self.0
                .audit()
                .log("create_share", &path, action, "refused", &details);
            Err(err)
        };
        if share_type != 3 {
            return refuse(
                "refuse_notifying_share",
                "refuses shares that notify a person or a group; only public links (share_type=3) are allowed",
            );
        }
        let share_with = opt_str(&args, "share_with")?.unwrap_or("");
        if !share_with.trim().is_empty() {
            return refuse(
                "refuse_notifying_share",
                "refuses share_with on a public link because that can notify a person",
            );
        }

        let permissions = opt_i64(&args, "permissions")?.unwrap_or(1);
        let expire_date = match opt_str(&args, "expire_date")? {
            Some(date) if !date.trim().is_empty() => Some(validate_date(date)?),
            _ => None,
        };
        let password = opt_str(&args, "password")?.filter(|password| !password.is_empty());
        let is_limited = expire_date.is_some() || password.is_some();
        if !is_limited || !opt_bool_or(&args, "confirm_public_link", false)? {
            return refuse(
                "refuse_public_link",
                "needs confirm_public_link=true and an expiry date or a password; the confirm is not an approval by the owner",
            );
        }

        // Each field stands by itself. The password is never written, only whether one is set.
        let mut new = json!({
            "path": path,
            "permissions": permissions,
            "expire_date": expire_date,
            "password_set": password.is_some(),
        });
        let mut form = vec![
            ("path".to_string(), path.clone()),
            ("shareType".to_string(), share_type.to_string()),
            ("permissions".to_string(), permissions.to_string()),
        ];
        form.extend(expire_date.map(|date| ("expireDate".to_string(), date)));
        form.extend(password.map(|password| ("password".to_string(), password.to_string())));
        if let Some(note) = opt_str(&args, "note")? {
            // Text for whoever opens the link.
            let note = validate_no_control_chars(note, "note", 512)?;
            new["note"] = json!(note);
            only_length(&mut new, "note");
            form.push(("note".to_string(), note));
        }
        let change = json!({ "old": Value::Null, "new": new });
        let ticket = self
            .0
            .audit()
            .intent("create_share", &path, "ocs_create_share", change)
            .await?;
        let res = self
            .0
            .ocs_request(
                Method::POST,
                "/ocs/v2.php/apps/files_sharing/api/v1/shares",
                &[],
                Some(&form),
            )
            .await
            .map(describe_links);
        // Nextcloud can add a right or a last day of its own.
        let made = res.as_ref().ok().map(|raw| {
            let link = &raw["ocs"]["data"];
            json!({
                "share_id": link["id"],
                "permissions": link["permissions"],
                "expiration": link["expiration"],
                "protected": link["protected"],
            })
        });
        ticket.done(&res, json!({ "made": made })).await;
        Ok(project_ocs(
            res?,
            &[
                "id",
                "path",
                "item_type",
                "url",
                "permissions",
                "expiration",
                "protected",
                "note",
            ],
        ))
    }
}

// 12. delete_share (write, destructive)
struct DeleteShareTool(Arc<NextcloudClient>);

#[async_trait]
impl ToolHandler for DeleteShareTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "delete_share".to_string(),
            description: "Delete an existing Nextcloud OCS share by share_id.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "share_id": { "type": "integer", "minimum": 1 }
                },
                "required": ["share_id"]
            }),
            annotations: ToolAnnotations::destructive(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let share_id = opt_i64(&args, "share_id")?
            .ok_or_else(|| McpError::Validation("share_id is required".to_string()))?;
        let share_id = validate_positive_i64(share_id, "share_id")?;
        let path = format!("/ocs/v2.php/apps/files_sharing/api/v1/shares/{share_id}");
        let target = share_id.to_string();
        let old = old_value(async {
            let answer = self
                .0
                .ocs_request(Method::GET, &path, &[], None)
                .await
                .ok()?;
            let share = answer.pointer("/ocs/data/0")?;
            // The link and its password stay out of the log. `share_with` is a name only for a
            // user, a group, an e-mail address, another cloud or a team.
            let mut share_with = share["share_with"].clone();
            let is_name = matches!(share["share_type"].as_i64(), Some(0 | 1 | 4 | 6 | 7));
            if !is_name && !share_with.is_null() {
                share_with = json!(REDACTED);
            }
            Some(json!({
                "path": share.get("path")?,
                "share_type": share.get("share_type"),
                "share_with": share_with,
                "permissions": share.get("permissions"),
                "expiration": share.get("expiration"),
            }))
        })
        .await;
        let change = json!({ "old": old, "new": Value::Null });
        let ticket = self
            .0
            .audit()
            .intent("delete_share", &target, "ocs_delete_share", change)
            .await?;
        let res = self.0.ocs_request(Method::DELETE, &path, &[], None).await;
        ticket.done(&res, Value::Null).await;
        res
    }
}

fn destination_folder(path: &str) -> &str {
    path.rsplit_once('/').map_or(
        "/",
        |(parent, _)| {
            if parent.is_empty() {
                "/"
            } else {
                parent
            }
        },
    )
}

fn complete_direct_share_response(meta: &Value, share_count: usize) -> bool {
    if !meta.is_object()
        || meta.get("status").and_then(Value::as_str) != Some("ok")
        || meta.get("statuscode").and_then(Value::as_i64) != Some(200)
        || meta.get("message").and_then(Value::as_str) != Some("OK")
    {
        return false;
    }
    match (meta.get("totalitems"), meta.get("itemsperpage")) {
        (None, None) => true,
        (Some(total), Some(per_page)) => match (total.as_u64(), per_page.as_u64()) {
            (Some(total), Some(per_page)) => {
                per_page > 0 && total == share_count as u64 && per_page >= total
            }
            _ => false,
        },
        _ => false,
    }
}

fn direct_public_link_in_shares(raw: &Value, folder: &str) -> &'static str {
    let Some(meta) = raw.pointer("/ocs/meta") else {
        return "unknown";
    };
    let Some(shares) = raw.pointer("/ocs/data").and_then(Value::as_array) else {
        return "unknown";
    };
    if !complete_direct_share_response(meta, shares.len())
        || !matches!(normalize_webdav_path(folder), Ok(normalized) if normalized == folder)
    {
        return "unknown";
    }
    let mut public_link = false;
    for share in shares {
        let Some(kind) = share.get("share_type").and_then(Value::as_i64) else {
            return "unknown";
        };
        let Some(path) = share.get("path").and_then(Value::as_str) else {
            return "unknown";
        };
        if kind < 0
            || share.get("item_type").and_then(Value::as_str) != Some("folder")
            || path != folder
        {
            return "unknown";
        }
        public_link |= kind == 3;
    }
    if public_link {
        "yes"
    } else {
        "no"
    }
}

async fn destination_folder_public_link(client: &NextcloudClient, folder: &str) -> &'static str {
    let query = [
        ("path".to_string(), folder.to_string()),
        ("reshares".to_string(), "true".to_string()),
    ];
    match client
        .ocs_request(
            Method::GET,
            "/ocs/v2.php/apps/files_sharing/api/v1/shares",
            &query,
            None,
        )
        .await
    {
        Ok(raw) => direct_public_link_in_shares(&raw, folder),
        Err(_) => "unknown",
    }
}

// 13. move_path (write, destructive)
struct MovePathTool(Arc<NextcloudClient>);

#[async_trait]
impl ToolHandler for MovePathTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "move_path".to_string(),
            description: "Move or rename a file/folder via WebDAV MOVE (traversal-guarded, overwrite defaults to false). After success, destination_folder is the parent folder and destination_folder_public_link reports only direct public-link records for that exact folder: yes for an exact type-3 folder match, no only when the complete direct OCS lookup returns none, and unknown for unavailable, ambiguous, noncanonical, or incomplete evidence. This does not evaluate ancestor or inherited sharing, link usability, or effective privacy. One read-only lookup follows the move; its failure does not change the completed move or retry it. No share URL, token, or password is returned."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "source_path": { "type": "string" },
                    "destination_path": { "type": "string" },
                    "overwrite": { "type": "boolean", "default": false }
                },
                "required": ["source_path", "destination_path"]
            }),
            annotations: ToolAnnotations::destructive(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let src = normalize_webdav_path(req_str(&args, "source_path")?)?;
        let dst = normalize_webdav_path(req_str(&args, "destination_path")?)?;
        let overwrite = opt_bool_or(&args, "overwrite", false)?;
        let change = json!({
            "old": { "path": src },
            "new": { "path": dst, "overwrite": overwrite },
        });
        let ticket = self
            .0
            .audit()
            .intent("move_path", &src, "webdav_move", change)
            .await?;
        let res = self.0.move_path(&src, &dst, overwrite).await;
        ticket
            .done(&res, json!({ "status": res.as_ref().ok() }))
            .await;
        match res {
            Ok(status) => {
                let folder = destination_folder(&dst).to_string();
                let public_link = destination_folder_public_link(self.0.as_ref(), &folder).await;
                Ok(json!({
                    "moved": true,
                    "source_path": src,
                    "destination_path": dst,
                    "destination_folder": folder,
                    "destination_folder_public_link": public_link,
                    "overwrite": overwrite,
                    "status": status
                }))
            }
            Err(error) => Err(error),
        }
    }
}

pub fn register_all(registry: &mut ToolRegistry, client: Arc<NextcloudClient>) {
    registry.register(StatusTool(Arc::clone(&client)));
    registry.register(ServerInfoTool(Arc::clone(&client)));
    registry.register(ListFilesTool(Arc::clone(&client)));
    registry.register(SearchFilesTool(Arc::clone(&client)));
    registry.register(GetFileMetadataTool(Arc::clone(&client)));
    registry.register(ListSharesTool(Arc::clone(&client)));
    registry.register(ListAppsTool(Arc::clone(&client)));
    registry.register(ListUsersTool(Arc::clone(&client)));
    registry.register(GetQuotaTool(Arc::clone(&client)));
    registry.register(CreateFolderTool(Arc::clone(&client)));
    registry.register(CreateShareTool(Arc::clone(&client)));
    registry.register(DeleteShareTool(Arc::clone(&client)));
    registry.register(MovePathTool(client));
}
