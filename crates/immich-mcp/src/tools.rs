use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use mcp_core::args::{opt_bool, opt_i64, opt_str, req_str};
use mcp_core::error::McpError;
use mcp_core::project::{project, project_each, project_page};
use mcp_core::protocol::{ToolAnnotations, ToolDefinition, ToolHandler, ToolRegistry};
use mcp_core::validate::validate_no_control_chars;
use regex::Regex;
use reqwest::Method;
use serde_json::{json, Map, Value};

use crate::client::ImmichClient;

fn re_uuid() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
            .expect("uuid regex")
    })
}

pub fn validate_uuid(raw: &str, field: &str) -> Result<String, McpError> {
    let trimmed = raw.trim();
    if !re_uuid().is_match(trimmed) {
        return Err(McpError::Validation(format!(
            "'{field}' must be a valid UUID"
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn validate_uuid_array(args: &Value, key: &str, max_len: usize) -> Result<Vec<String>, McpError> {
    let arr = args
        .get(key)
        .and_then(|v| v.as_array())
        .ok_or_else(|| McpError::Validation(format!("'{key}' must be an array of UUIDs")))?;
    if arr.is_empty() || arr.len() > max_len {
        return Err(McpError::Validation(format!(
            "'{key}' must contain 1..={max_len} UUIDs"
        )));
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            McpError::Validation(format!("'{key}' elements must be UUID strings"))
        })?;
        out.push(validate_uuid(s, key)?);
    }
    Ok(out)
}

// 1. ping
struct PingTool(Arc<ImmichClient>);

#[async_trait]
impl ToolHandler for PingTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "ping".to_string(),
            description: "Ping Immich server health endpoint (/api/server/ping).".to_string(),
            input_schema: json!({ "type": "object", "properties": {} }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, _args: Value) -> Result<Value, McpError> {
        let raw = self
            .0
            .request(Method::GET, "/api/server/ping", &[], None)
            .await?;
        Ok(project(&raw, &["res"]))
    }
}

// 2. get_server_info
struct GetServerInfoTool(Arc<ImmichClient>);

#[async_trait]
impl ToolHandler for GetServerInfoTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_server_info".to_string(),
            description:
                "Fetch Immich server version, build, and runtime info (/api/server/about)."
                    .to_string(),
            input_schema: json!({ "type": "object", "properties": {} }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, _args: Value) -> Result<Value, McpError> {
        let raw = self
            .0
            .request(Method::GET, "/api/server/about", &[], None)
            .await?;
        Ok(project(
            &raw,
            &[
                "version",
                "versionUrl",
                "build",
                "buildUrl",
                "buildImage",
                "buildImageUrl",
                "nodejs",
                "ffmpeg",
                "imagemagick",
                "libvips",
                "exiftool",
                "repository",
                "repositoryUrl",
                "sourceRef",
                "sourceCommit",
                "sourceUrl",
                "thirdPartySourceUrl",
                "thirdPartyBugFeatureUrl",
                "licensed",
            ],
        ))
    }
}

// 3. get_storage_stats
struct GetStorageStatsTool(Arc<ImmichClient>);

#[async_trait]
impl ToolHandler for GetStorageStatsTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_storage_stats".to_string(),
            description:
                "Fetch Immich storage, photo, and video statistics (/api/server/statistics)."
                    .to_string(),
            input_schema: json!({ "type": "object", "properties": {} }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, _args: Value) -> Result<Value, McpError> {
        let raw = self
            .0
            .request(Method::GET, "/api/server/statistics", &[], None)
            .await?;
        Ok(project(
            &raw,
            &["photos", "videos", "usage", "usageByUser", "usageRaw"],
        ))
    }
}

// 4. list_albums
struct ListAlbumsTool(Arc<ImmichClient>);

#[async_trait]
impl ToolHandler for ListAlbumsTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_albums".to_string(),
            description: "List Immich albums (optionally filtered by shared status).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "shared": { "type": "boolean" }
                }
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let mut query = Vec::new();
        if let Some(shared) = opt_bool(&args, "shared")? {
            query.push(("shared".to_string(), shared.to_string()));
        }
        let raw = self
            .0
            .request(Method::GET, "/api/albums", &query, None)
            .await?;
        Ok(project_each(
            &raw,
            &[
                "id",
                "albumName",
                "description",
                "albumThumbnailAssetId",
                "shared",
                "isShared",
                "assetCount",
                "ownerId",
                "owner",
                "createdAt",
                "updatedAt",
                "startDate",
                "endDate",
                "lastModifiedAssetTimestamp",
                "hasSharedLink",
                "isActivityEnabled",
                "order",
            ],
        ))
    }
}

// 5. get_album
struct GetAlbumTool(Arc<ImmichClient>);

#[async_trait]
impl ToolHandler for GetAlbumTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_album".to_string(),
            description: "Fetch details and assets for a single Immich album by UUID.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "album_id": { "type": "string", "description": "Album UUID" },
                    "without_assets": { "type": "boolean", "default": false }
                },
                "required": ["album_id"]
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let id = validate_uuid(req_str(&args, "album_id")?, "album_id")?;
        let mut query = Vec::new();
        if let Some(wa) = opt_bool(&args, "without_assets")? {
            query.push(("withoutAssets".to_string(), wa.to_string()));
        }
        let path = format!("/api/albums/{id}");
        let raw = self.0.request(Method::GET, &path, &query, None).await?;
        let mut album = project(
            &raw,
            &[
                "id",
                "albumName",
                "description",
                "albumThumbnailAssetId",
                "shared",
                "isShared",
                "assetCount",
                "ownerId",
                "owner",
                "createdAt",
                "updatedAt",
                "startDate",
                "endDate",
                "assets",
                "sharedUsers",
            ],
        );
        if let Some(assets) = raw.get("assets") {
            if let Some(obj) = album.as_object_mut() {
                obj.insert(
                    "assets".to_string(),
                    project_each(
                        assets,
                        &[
                            "id",
                            "type",
                            "originalFileName",
                            "fileCreatedAt",
                            "fileModifiedAt",
                            "updatedAt",
                            "isFavorite",
                            "isArchived",
                            "duration",
                            "exifInfo",
                            "thumbhash",
                            "localDateTime",
                            "width",
                            "height",
                        ],
                    ),
                );
            }
        }
        Ok(album)
    }
}

// 6. search_assets
struct SearchAssetsTool(Arc<ImmichClient>);

#[async_trait]
impl ToolHandler for SearchAssetsTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "search_assets".to_string(),
            description: "Search Immich assets using CLIP smart search (when query is set) or metadata search."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Semantic/CLIP search text" },
                    "city": { "type": "string" },
                    "country": { "type": "string" },
                    "taken_after": { "type": "string", "description": "ISO-8601 timestamp" },
                    "taken_before": { "type": "string", "description": "ISO-8601 timestamp" },
                    "asset_type": { "type": "string", "enum": ["IMAGE", "VIDEO", "AUDIO", "OTHER"] },
                    "page": { "type": "integer", "minimum": 1, "default": 1 },
                    "size": { "type": "integer", "minimum": 1, "maximum": 100, "default": 25 }
                }
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let mut body = Map::new();
        let mut is_smart = false;

        if let Some(q) = opt_str(&args, "query")? {
            let clean = validate_no_control_chars(q.trim(), "query", 256)?;
            if !clean.is_empty() {
                body.insert("query".to_string(), Value::String(clean));
                is_smart = true;
            }
        }
        if let Some(city) = opt_str(&args, "city")? {
            body.insert(
                "city".to_string(),
                Value::String(validate_no_control_chars(city.trim(), "city", 128)?),
            );
        }
        if let Some(country) = opt_str(&args, "country")? {
            body.insert(
                "country".to_string(),
                Value::String(validate_no_control_chars(country.trim(), "country", 128)?),
            );
        }
        if let Some(after) = opt_str(&args, "taken_after")? {
            body.insert(
                "takenAfter".to_string(),
                Value::String(validate_no_control_chars(after.trim(), "taken_after", 64)?),
            );
        }
        if let Some(before) = opt_str(&args, "taken_before")? {
            body.insert(
                "takenBefore".to_string(),
                Value::String(validate_no_control_chars(
                    before.trim(),
                    "taken_before",
                    64,
                )?),
            );
        }
        if let Some(t) = opt_str(&args, "asset_type")? {
            if !matches!(t, "IMAGE" | "VIDEO" | "AUDIO" | "OTHER") {
                return Err(McpError::Validation(
                    "asset_type must be IMAGE, VIDEO, AUDIO, or OTHER".to_string(),
                ));
            }
            body.insert("type".to_string(), Value::String(t.to_string()));
        }

        let page = opt_i64(&args, "page")?.unwrap_or(1);
        let size = opt_i64(&args, "size")?.unwrap_or(25);
        if !(1..=10_000).contains(&page) {
            return Err(McpError::Validation("page must be 1..=10000".to_string()));
        }
        if !(1..=100).contains(&size) {
            return Err(McpError::Validation("size must be 1..=100".to_string()));
        }
        body.insert("page".to_string(), json!(page));
        body.insert("size".to_string(), json!(size));

        let endpoint = if is_smart {
            "/api/search/smart"
        } else {
            "/api/search/metadata"
        };
        let payload = Value::Object(body);
        let raw = self
            .0
            .request(Method::POST, endpoint, &[], Some(&payload))
            .await?;
        let mut out = project(&raw, &["albums"]);
        if let Some(assets) = raw.get("assets") {
            if let Some(obj) = out.as_object_mut() {
                let mut assets_out = project(assets, &["total", "count", "nextPage", "facets"]);
                if let Some(items) = assets.get("items") {
                    if let Some(aobj) = assets_out.as_object_mut() {
                        aobj.insert(
                            "items".to_string(),
                            project_each(
                                items,
                                &[
                                    "id",
                                    "type",
                                    "originalFileName",
                                    "fileCreatedAt",
                                    "isFavorite",
                                    "isArchived",
                                    "duration",
                                    "exifInfo",
                                    "localDateTime",
                                ],
                            ),
                        );
                    }
                }
                obj.insert("assets".to_string(), assets_out);
            }
        }
        Ok(out)
    }
}

// 7. list_people
struct ListPeopleTool(Arc<ImmichClient>);

#[async_trait]
impl ToolHandler for ListPeopleTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_people".to_string(),
            description: "List recognized people/faces in Immich.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "with_hidden": { "type": "boolean", "default": false },
                    "page": { "type": "integer", "minimum": 1 },
                    "size": { "type": "integer", "minimum": 1, "maximum": 500 }
                }
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let mut query = Vec::new();
        if let Some(wh) = opt_bool(&args, "with_hidden")? {
            query.push(("withHidden".to_string(), wh.to_string()));
        }
        if let Some(page) = opt_i64(&args, "page")? {
            if !(1..=10_000).contains(&page) {
                return Err(McpError::Validation("page must be 1..=10000".to_string()));
            }
            query.push(("page".to_string(), page.to_string()));
        }
        if let Some(size) = opt_i64(&args, "size")? {
            if !(1..=500).contains(&size) {
                return Err(McpError::Validation("size must be 1..=500".to_string()));
            }
            query.push(("size".to_string(), size.to_string()));
        }
        let raw = self
            .0
            .request(Method::GET, "/api/people", &query, None)
            .await?;
        let mut out = project(&raw, &["total", "hidden", "hasNextPage"]);
        if let Some(people) = raw.get("people") {
            if let Some(obj) = out.as_object_mut() {
                obj.insert(
                    "people".to_string(),
                    project_each(
                        people,
                        &[
                            "id",
                            "name",
                            "birthDate",
                            "thumbnailPath",
                            "isHidden",
                            "isFavorite",
                            "updatedAt",
                            "color",
                        ],
                    ),
                );
            }
        } else if raw.as_array().is_some() {
            return Ok(project_each(
                &raw,
                &[
                    "id",
                    "name",
                    "birthDate",
                    "thumbnailPath",
                    "isHidden",
                    "isFavorite",
                    "updatedAt",
                ],
            ));
        }
        Ok(out)
    }
}

// 8. get_timeline_buckets
struct GetTimelineBucketsTool(Arc<ImmichClient>);

#[async_trait]
impl ToolHandler for GetTimelineBucketsTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_timeline_buckets".to_string(),
            description: "Fetch Immich timeline buckets grouped by MONTH or DAY.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "size": { "type": "string", "enum": ["MONTH", "DAY"], "default": "MONTH" },
                    "is_archived": { "type": "boolean" }
                }
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let size = opt_str(&args, "size")?.unwrap_or("MONTH");
        if size != "MONTH" && size != "DAY" {
            return Err(McpError::Validation(
                "size must be 'MONTH' or 'DAY'".to_string(),
            ));
        }
        let mut query = vec![("size".to_string(), size.to_string())];
        if let Some(arch) = opt_bool(&args, "is_archived")? {
            query.push(("isArchived".to_string(), arch.to_string()));
        }
        let raw = self
            .0
            .request(Method::GET, "/api/timeline/buckets", &query, None)
            .await?;
        Ok(project_page(&raw, &["timeBucket", "count"]))
    }
}

// 9. create_album (write, control)
struct CreateAlbumTool(Arc<ImmichClient>);

#[async_trait]
impl ToolHandler for CreateAlbumTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "create_album".to_string(),
            description:
                "Create a new Immich album with optional description and initial asset UUIDs."
                    .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "album_name": { "type": "string" },
                    "description": { "type": "string" },
                    "asset_ids": { "type": "array", "items": { "type": "string" } }
                },
                "required": ["album_name"]
            }),
            annotations: ToolAnnotations::control(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let name =
            validate_no_control_chars(req_str(&args, "album_name")?.trim(), "album_name", 200)?;
        if name.is_empty() {
            return Err(McpError::Validation(
                "album_name must not be empty".to_string(),
            ));
        }
        let mut body = Map::new();
        body.insert("albumName".to_string(), Value::String(name.clone()));
        if let Some(desc) = opt_str(&args, "description")? {
            body.insert(
                "description".to_string(),
                Value::String(validate_no_control_chars(desc.trim(), "description", 1024)?),
            );
        }
        if args.get("asset_ids").is_some() && !args["asset_ids"].is_null() {
            let ids = validate_uuid_array(&args, "asset_ids", 500)?;
            body.insert("assetIds".to_string(), json!(ids));
        }

        let payload = Value::Object(body);
        let res = self
            .0
            .request(Method::POST, "/api/albums", &[], Some(&payload))
            .await;

        match res {
            Ok(data) => {
                self.0
                    .audit()
                    .log("create_album", &name, "post_album", "ok", &payload);
                Ok(data)
            }
            Err(e) => {
                self.0.audit().log(
                    "create_album",
                    &name,
                    "post_album",
                    "error",
                    &json!({ "error": e.to_string() }),
                );
                Err(e)
            }
        }
    }
}

// 10. add_assets_to_album (write, idempotent)
struct AddAssetsToAlbumTool(Arc<ImmichClient>);

#[async_trait]
impl ToolHandler for AddAssetsToAlbumTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "add_assets_to_album".to_string(),
            description: "Add validated asset UUIDs to an existing Immich album.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "album_id": { "type": "string" },
                    "asset_ids": { "type": "array", "items": { "type": "string" } }
                },
                "required": ["album_id", "asset_ids"]
            }),
            annotations: ToolAnnotations::write_idempotent(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let album_id = validate_uuid(req_str(&args, "album_id")?, "album_id")?;
        let asset_ids = validate_uuid_array(&args, "asset_ids", 500)?;
        let payload = json!({ "ids": asset_ids });
        let path = format!("/api/albums/{album_id}/assets");
        let res = self
            .0
            .request(Method::PUT, &path, &[], Some(&payload))
            .await;

        match res {
            Ok(data) => {
                self.0.audit().log(
                    "add_assets_to_album",
                    &album_id,
                    "put_album_assets",
                    "ok",
                    &json!({ "count": asset_ids.len() }),
                );
                Ok(data)
            }
            Err(e) => {
                self.0.audit().log(
                    "add_assets_to_album",
                    &album_id,
                    "put_album_assets",
                    "error",
                    &json!({ "error": e.to_string() }),
                );
                Err(e)
            }
        }
    }
}

pub fn register_all(registry: &mut ToolRegistry, client: Arc<ImmichClient>) {
    registry.register(PingTool(Arc::clone(&client)));
    registry.register(GetServerInfoTool(Arc::clone(&client)));
    registry.register(GetStorageStatsTool(Arc::clone(&client)));
    registry.register(ListAlbumsTool(Arc::clone(&client)));
    registry.register(GetAlbumTool(Arc::clone(&client)));
    registry.register(SearchAssetsTool(Arc::clone(&client)));
    registry.register(ListPeopleTool(Arc::clone(&client)));
    registry.register(GetTimelineBucketsTool(Arc::clone(&client)));
    registry.register(CreateAlbumTool(Arc::clone(&client)));
    registry.register(AddAssetsToAlbumTool(client));
}
