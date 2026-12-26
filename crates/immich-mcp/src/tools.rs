use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use mcp_core::args::{opt_bool, opt_i64, opt_str, req_str};
use mcp_core::error::McpError;
use mcp_core::project::{not_there, project, project_named_list, project_page};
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

const ALBUM_FIELDS: &[&str] = &[
    "id",
    "albumName",
    "description",
    "albumThumbnailAssetId",
    "shared",
    "assetCount",
    "createdAt",
    "updatedAt",
    "startDate",
    "endDate",
    "lastModifiedAssetTimestamp",
    "hasSharedLink",
    "isActivityEnabled",
    "isPinned",
    "order",
    "albumUsers.role",
    "albumUsers.user.{id,name,email}",
    "contributorCounts.{userId,assetCount}",
];
const ASSET_FIELDS: &[&str] = &[
    "id",
    "type",
    "originalFileName",
    "fileCreatedAt",
    "fileModifiedAt",
    "localDateTime",
    "updatedAt",
    "isFavorite",
    "isArchived",
    "isTrashed",
    "visibility",
    "duration",
    "width",
    "height",
    "exifInfo.{dateTimeOriginal,timeZone,city,state,country,latitude,longitude}",
    "exifInfo.{make,model,lensModel,fNumber,focalLength,iso,exposureTime}",
    "exifInfo.{description,rating,fileSizeInByte,exifImageWidth,exifImageHeight,orientation}",
    "people.{id,name}",
    "tags.{id,value}",
];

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
        Ok(project(raw, &["res"]))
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
            raw,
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
            raw,
            &[
                "photos",
                "videos",
                "usage",
                "usagePhotos",
                "usageVideos",
                "usageByUser.{userId,userName,photos,videos,usage,usagePhotos,usageVideos}",
                "usageByUser.quotaSizeInBytes",
            ],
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
            description: "List Immich albums (optionally filtered by shared status and ownership)."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "is_shared": { "type": "boolean" },
                    "is_owned": { "type": "boolean" }
                }
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let mut query = Vec::new();
        if let Some(shared) = opt_bool(&args, "is_shared")? {
            query.push(("isShared".to_string(), shared.to_string()));
        }
        if let Some(owned) = opt_bool(&args, "is_owned")? {
            query.push(("isOwned".to_string(), owned.to_string()));
        }
        let raw = self
            .0
            .request(Method::GET, "/api/albums", &query, None)
            .await?;
        Ok(project(raw, ALBUM_FIELDS))
    }
}

// 5. get_album
struct GetAlbumTool(Arc<ImmichClient>);

#[async_trait]
impl ToolHandler for GetAlbumTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_album".to_string(),
            description: "Fetch a single Immich album by UUID, without its assets. `search_assets` with `album_id` finds them, `assetCount` says how many there are in all."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "album_id": { "type": "string", "description": "Album UUID" }
                },
                "required": ["album_id"]
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let id = validate_uuid(req_str(&args, "album_id")?, "album_id")?;
        let path = format!("/api/albums/{id}");
        let raw = self.0.request(Method::GET, &path, &[], None).await?;
        Ok(project(raw, ALBUM_FIELDS))
    }
}

// 6. search_assets
struct SearchAssetsTool(Arc<ImmichClient>);

#[async_trait]
impl ToolHandler for SearchAssetsTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "search_assets".to_string(),
            description: "Search Immich assets using CLIP smart search (when query is set) or metadata search. One answer is one page: if `nextPage` or `nextCursor` is not null there are more, so ask again with the next `page`. `duration` is in milliseconds."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Semantic/CLIP search text" },
                    "album_id": { "type": "string", "description": "Only assets of this album (UUID)" },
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
        if let Some(album) = opt_str(&args, "album_id")? {
            let id = validate_uuid(album, "album_id")?;
            body.insert("albumIds".to_string(), json!([id]));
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
        // Place, camera and people come only on request. The smart search knows no people.
        body.insert("withExif".to_string(), json!(true));

        let endpoint = if is_smart {
            "/api/search/smart"
        } else {
            body.insert("withPeople".to_string(), json!(true));
            "/api/search/metadata"
        };
        let payload = Value::Object(body);
        let raw = self
            .0
            .request(Method::POST, endpoint, &[], Some(&payload))
            .await?;
        Ok(project_named_list(
            raw,
            "assets.items",
            ASSET_FIELDS,
            &["assets.{total,count,nextPage,nextCursor}"],
        ))
    }
}

fn project_people(raw: Value) -> Result<Value, McpError> {
    let entries = match &raw {
        Value::Array(entries) => entries,
        _ => match raw.get("people") {
            Some(Value::Array(entries)) => entries,
            _ => return Err(not_there("list of people")),
        },
    };
    if entries.iter().any(|entry| !entry.is_object()) {
        return Err(not_there("list of person objects"));
    }
    Ok(project_named_list(
        raw,
        "people",
        &[
            "id",
            "name",
            "birthDate",
            "isHidden",
            "isFavorite",
            "updatedAt",
            "color",
        ],
        &["total", "hidden", "hasNextPage"],
    ))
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
        project_people(raw)
    }
}

// 8. get_timeline_buckets
struct GetTimelineBucketsTool(Arc<ImmichClient>);

#[async_trait]
impl ToolHandler for GetTimelineBucketsTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_timeline_buckets".to_string(),
            description: "Count Immich assets per timeline bucket. `timeBucket` is the first day of the bucket."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "visibility": {
                        "type": "string",
                        "enum": ["archive", "timeline", "hidden", "locked"]
                    }
                }
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let mut query = Vec::new();
        if let Some(visibility) = opt_str(&args, "visibility")? {
            query.push(("visibility".to_string(), visibility.to_string()));
        }
        let raw = self
            .0
            .request(Method::GET, "/api/timeline/buckets", &query, None)
            .await?;
        Ok(project_page(raw, &["timeBucket", "count"]))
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
        let change = json!({ "old": Value::Null, "new": payload });
        let ticket = self
            .0
            .audit()
            .intent("create_album", &name, "post_album", change)
            .await?;
        let res = self
            .0
            .request(Method::POST, "/api/albums", &[], Some(&payload))
            .await;
        ticket.done(&res, Value::Null).await;
        res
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
        // Only the answer says which of them were in the album before.
        let change = json!({ "old": "unknown", "new": payload });
        let ticket = self
            .0
            .audit()
            .intent("add_assets_to_album", &album_id, "put_album_assets", change)
            .await?;
        let answer = self
            .0
            .request(Method::PUT, &path, &[], Some(&payload))
            .await;
        let there = answer.as_ref().ok().and_then(already_there);
        let res = answer.and_then(all_added);
        ticket.done(&res, there.unwrap_or_default()).await;
        res
    }
}

/// Who takes the call back has to leave these assets in the album.
fn already_there(answer: &Value) -> Option<Value> {
    let entries = answer.as_array()?.iter();
    let there = entries.filter(|e| e["error"] == "duplicate");
    let there: Vec<&Value> = there.map(|e| &e["id"]).collect();
    Some(json!({ "already_there": there }))
}

/// Immich answers 200 with one entry per asset. An asset that was in the album before is fine.
fn all_added(answer: Value) -> Result<Value, McpError> {
    let Some(entries) = answer.as_array() else {
        let unclear = McpError::Upstream {
            status: 502,
            message: "Immich did not say which assets were added".to_string(),
        };
        return Err(unclear.after_write());
    };
    let refused = |e: &&Value| e["success"] == false && e["error"] != "duplicate";
    let refused: Vec<&Value> = entries.iter().filter(refused).collect();
    if refused.is_empty() {
        return Ok(answer);
    }
    Err(McpError::Upstream {
        status: 200,
        message: format!(
            "{} of {} assets were not added: {}",
            refused.len(),
            entries.len(),
            json!(refused)
        ),
    })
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_an_entry_per_asset_nobody_knows_what_was_added() {
        assert!(!all_added(Value::Null).unwrap_err().is_final());
        assert!(all_added(json!([{ "id": "a", "success": true }])).is_ok());
    }
}
