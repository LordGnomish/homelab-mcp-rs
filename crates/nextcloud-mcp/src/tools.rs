use std::sync::Arc;

use async_trait::async_trait;
use mcp_core::args::{opt_bool_or, opt_i64, opt_str, req_str};
use mcp_core::error::McpError;
use mcp_core::project::{drop_secret_keys, project, project_each};
use mcp_core::protocol::{ToolAnnotations, ToolDefinition, ToolHandler, ToolRegistry};
use mcp_core::validate::{validate_no_control_chars, validate_positive_i64};
use reqwest::Method;
use serde_json::{json, Value};
use urlencoding::encode;

use crate::client::{normalize_webdav_path, NextcloudClient};

fn project_ocs(raw: &Value, data_fields: &[&str]) -> Value {
    let mut out = json!({});
    if let Some(ocs) = raw.get("ocs") {
        let mut ocs_out = project(ocs, &["meta"]);
        if let Some(data) = ocs.get("data") {
            if let Some(obj) = ocs_out.as_object_mut() {
                obj.insert("data".to_string(), project(data, data_fields));
            }
        }
        out["ocs"] = drop_secret_keys(&ocs_out);
    }
    out
}

fn project_ocs_search(raw: &Value) -> Value {
    let mut out = json!({});
    if let Some(ocs) = raw.get("ocs") {
        let mut ocs_out = project(ocs, &["meta"]);
        if let Some(data) = ocs.get("data") {
            let mut data_out = project(data, &["name", "isPaginated", "cursor"]);
            if let Some(entries) = data.get("entries") {
                if let Some(obj) = data_out.as_object_mut() {
                    obj.insert(
                        "entries".to_string(),
                        project_each(
                            entries,
                            &[
                                "title",
                                "subline",
                                "resourceUrl",
                                "icon",
                                "rounded",
                                "attributes",
                            ],
                        ),
                    );
                }
            }
            if let Some(obj) = ocs_out.as_object_mut() {
                obj.insert("data".to_string(), data_out);
            }
        }
        out["ocs"] = drop_secret_keys(&ocs_out);
    }
    out
}

fn project_ocs_shares(raw: &Value) -> Value {
    let mut out = json!({});
    if let Some(ocs) = raw.get("ocs") {
        let mut ocs_out = project(ocs, &["meta"]);
        if let Some(data) = ocs.get("data") {
            if let Some(obj) = ocs_out.as_object_mut() {
                obj.insert(
                    "data".to_string(),
                    project_each(
                        data,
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
                            "mail_send",
                            "hide_download",
                        ],
                    ),
                );
            }
        }
        out["ocs"] = drop_secret_keys(&ocs_out);
    }
    out
}

fn validate_date_ymd(raw: &str, field: &str) -> Result<String, McpError> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes[0..4].iter().all(|b| b.is_ascii_digit())
        || !bytes[5..7].iter().all(|b| b.is_ascii_digit())
        || !bytes[8..10].iter().all(|b| b.is_ascii_digit())
    {
        return Err(McpError::Validation(format!(
            "'{field}' must be formatted as YYYY-MM-DD"
        )));
    }
    Ok(trimmed.to_string())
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
            &raw,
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
            &raw,
            &["nextcloud", "server", "activeUsers", "php", "database"],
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
            description: "List files and folders in a Nextcloud WebDAV directory (Depth: 1)."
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
        let entries = self.0.propfind(&path, 1).await?;
        let projected = project_each(
            &Value::Array(entries),
            &[
                "href",
                "name",
                "is_dir",
                "content_length",
                "content_type",
                "last_modified",
                "etag",
            ],
        );
        Ok(json!({
            "path": path,
            "count": projected.as_array().map(|a| a.len()).unwrap_or(0),
            "entries": projected
        }))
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
        Ok(project_ocs_search(&raw))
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
        Ok(json!({
            "path": path,
            "metadata": project(
                &item,
                &[
                    "href",
                    "name",
                    "is_dir",
                    "content_length",
                    "content_type",
                    "last_modified",
                    "etag",
                ],
            )
        }))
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
        Ok(project_ocs_shares(&raw))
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
        Ok(project_ocs(&raw, &["apps"]))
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
        Ok(project_ocs(&raw, &["users"]))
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
            &raw,
            &[
                "id",
                "enabled",
                "email",
                "displayname",
                "quota",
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
        let res = self.0.mkcol(&path).await;
        match res {
            Ok(status) => {
                self.0.audit().log(
                    "create_folder",
                    &path,
                    "webdav_mkcol",
                    "ok",
                    &json!({ "status": status }),
                );
                Ok(json!({ "created": true, "path": path, "status": status }))
            }
            Err(e) => {
                self.0.audit().log(
                    "create_folder",
                    &path,
                    "webdav_mkcol",
                    "error",
                    &json!({ "error": e.to_string() }),
                );
                Err(e)
            }
        }
    }
}

// 11. create_share (write, control)
struct CreateShareTool(Arc<NextcloudClient>);

#[async_trait]
impl ToolHandler for CreateShareTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "create_share".to_string(),
            description: "Create a Nextcloud public-link share (share_type=3). Shares that notify a person or a group are refused."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "share_type": { "type": "integer", "enum": [0, 1, 3, 4] },
                    "share_with": { "type": "string" },
                    "permissions": { "type": "integer", "minimum": 1, "maximum": 31 },
                    "expire_date": { "type": "string", "description": "YYYY-MM-DD" },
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
        if share_type != 3 {
            let err = McpError::Forbidden(
                "create_share refuses shares that notify a person or a group; only public links (share_type=3) are allowed"
                    .to_string(),
            );
            self.0.audit().log(
                "create_share",
                &path,
                "refuse_notifying_share",
                "refused",
                &json!({ "share_type": share_type, "error": err.to_string() }),
            );
            return Err(err);
        }

        let mut form = vec![
            ("path".to_string(), path.clone()),
            ("shareType".to_string(), share_type.to_string()),
        ];

        if let Some(sw) = opt_str(&args, "share_with")? {
            let share_with = validate_no_control_chars(sw.trim(), "share_with", 128)?;
            if !share_with.is_empty() {
                let err = McpError::Forbidden(
                    "create_share refuses share_with on a public link because that can notify a person"
                        .to_string(),
                );
                self.0.audit().log(
                    "create_share",
                    &path,
                    "refuse_notifying_share",
                    "refused",
                    &json!({ "share_type": share_type, "error": err.to_string() }),
                );
                return Err(err);
            }
        }

        if let Some(perms) = opt_i64(&args, "permissions")? {
            if !(1..=31).contains(&perms) {
                return Err(McpError::Validation(
                    "permissions must be 1..=31".to_string(),
                ));
            }
            form.push(("permissions".to_string(), perms.to_string()));
        }

        if let Some(exp) = opt_str(&args, "expire_date")? {
            form.push((
                "expireDate".to_string(),
                validate_date_ymd(exp, "expire_date")?,
            ));
        }

        if let Some(note) = opt_str(&args, "note")? {
            form.push((
                "note".to_string(),
                validate_no_control_chars(note, "note", 512)?,
            ));
        }

        let res = self
            .0
            .ocs_request(
                Method::POST,
                "/ocs/v2.php/apps/files_sharing/api/v1/shares",
                &[],
                Some(&form),
            )
            .await;

        match res {
            Ok(data) => {
                self.0.audit().log(
                    "create_share",
                    &path,
                    "ocs_create_share",
                    "ok",
                    &json!({ "share_type": share_type }),
                );
                Ok(data)
            }
            Err(e) => {
                self.0.audit().log(
                    "create_share",
                    &path,
                    "ocs_create_share",
                    "error",
                    &json!({ "share_type": share_type, "error": e.to_string() }),
                );
                Err(e)
            }
        }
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
        let res = self.0.ocs_request(Method::DELETE, &path, &[], None).await;
        match res {
            Ok(data) => {
                self.0.audit().log(
                    "delete_share",
                    &share_id.to_string(),
                    "ocs_delete_share",
                    "ok",
                    &json!({ "share_id": share_id }),
                );
                Ok(data)
            }
            Err(e) => {
                self.0.audit().log(
                    "delete_share",
                    &share_id.to_string(),
                    "ocs_delete_share",
                    "error",
                    &json!({ "share_id": share_id, "error": e.to_string() }),
                );
                Err(e)
            }
        }
    }
}

// 13. move_path (write, destructive)
struct MovePathTool(Arc<NextcloudClient>);

#[async_trait]
impl ToolHandler for MovePathTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "move_path".to_string(),
            description: "Move or rename a file/folder via WebDAV MOVE (traversal-guarded, overwrite defaults to false)."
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
        let res = self.0.move_path(&src, &dst, overwrite).await;
        match res {
            Ok(status) => {
                self.0.audit().log(
                    "move_path",
                    &src,
                    "webdav_move",
                    "ok",
                    &json!({ "source": src, "destination": dst, "overwrite": overwrite, "status": status }),
                );
                Ok(json!({
                    "moved": true,
                    "source_path": src,
                    "destination_path": dst,
                    "overwrite": overwrite,
                    "status": status
                }))
            }
            Err(e) => {
                self.0.audit().log(
                    "move_path",
                    &src,
                    "webdav_move",
                    "error",
                    &json!({ "source": src, "destination": dst, "error": e.to_string() }),
                );
                Err(e)
            }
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
