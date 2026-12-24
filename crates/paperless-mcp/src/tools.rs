use std::sync::Arc;

use async_trait::async_trait;
use mcp_core::args::{opt_i64, opt_str, req_str};
use mcp_core::audit::old_value;
use mcp_core::error::McpError;
use mcp_core::project::{project, project_results_page};
use mcp_core::protocol::{ToolAnnotations, ToolDefinition, ToolHandler, ToolRegistry};
use mcp_core::validate::{validate_no_control_chars, validate_positive_i64};
use reqwest::Method;
use serde_json::{json, Map, Value};

use crate::client::PaperlessClient;

fn req_pos_id(args: &Value, key: &str) -> Result<i64, McpError> {
    let val = opt_i64(args, key)?
        .ok_or_else(|| McpError::Validation(format!("Missing required integer '{key}'")))?;
    validate_positive_i64(val, key)
}

fn opt_pos_id_array(args: &Value, key: &str) -> Result<Option<Vec<i64>>, McpError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(arr)) => {
            if arr.len() > 100 {
                return Err(McpError::Validation(format!(
                    "'{key}' cannot contain more than 100 IDs"
                )));
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let id = item.as_i64().ok_or_else(|| {
                    McpError::Validation(format!("'{key}' elements must be positive integers"))
                })?;
                out.push(validate_positive_i64(id, key)?);
            }
            Ok(Some(out))
        }
        Some(_) => Err(McpError::Validation(format!("'{key}' must be an array"))),
    }
}

fn validate_hex_color(raw: &str) -> Result<String, McpError> {
    let s = raw.trim();
    let bytes = s.as_bytes();
    if bytes.len() != 7 || bytes[0] != b'#' || !bytes[1..].iter().all(|b| b.is_ascii_hexdigit()) {
        return Err(McpError::Validation(
            "color must be a 6-digit hex string like '#2b6cb0'".to_string(),
        ));
    }
    Ok(s.to_string())
}

// 1. search_documents
struct SearchDocumentsTool(Arc<PaperlessClient>);

#[async_trait]
impl ToolHandler for SearchDocumentsTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "search_documents".to_string(),
            description: "Search Paperless-ngx documents by full-text query, tags, correspondent, or document type."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "tag_ids": { "type": "array", "items": { "type": "integer", "minimum": 1 } },
                    "correspondent_id": { "type": "integer", "minimum": 1 },
                    "document_type_id": { "type": "integer", "minimum": 1 },
                    "ordering": { "type": "string", "enum": ["created", "-created", "added", "-added", "title", "-title", "correspondent", "-correspondent"] },
                    "page": { "type": "integer", "minimum": 1 },
                    "page_size": { "type": "integer", "minimum": 1, "maximum": 100 }
                }
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let mut query = Vec::new();
        if let Some(q) = opt_str(&args, "query")? {
            let clean = validate_no_control_chars(q.trim(), "query", 256)?;
            if !clean.is_empty() {
                query.push(("query".to_string(), clean));
            }
        }
        if let Some(ids) = opt_pos_id_array(&args, "tag_ids")? {
            if !ids.is_empty() {
                let csv = ids
                    .iter()
                    .map(|i| i.to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                query.push(("tags__id__in".to_string(), csv));
            }
        }
        if let Some(cid) = opt_i64(&args, "correspondent_id")? {
            query.push((
                "correspondent__id".to_string(),
                validate_positive_i64(cid, "correspondent_id")?.to_string(),
            ));
        }
        if let Some(dtid) = opt_i64(&args, "document_type_id")? {
            query.push((
                "document_type__id".to_string(),
                validate_positive_i64(dtid, "document_type_id")?.to_string(),
            ));
        }
        if let Some(ord) = opt_str(&args, "ordering")? {
            const ALLOWED: &[&str] = &[
                "created",
                "-created",
                "added",
                "-added",
                "title",
                "-title",
                "correspondent",
                "-correspondent",
            ];
            if !ALLOWED.contains(&ord) {
                return Err(McpError::Validation(
                    "ordering must be one of created/-created/added/-added/title/-title/correspondent/-correspondent".to_string(),
                ));
            }
            query.push(("ordering".to_string(), ord.to_string()));
        }
        let page = opt_i64(&args, "page")?.unwrap_or(1);
        let page_size = opt_i64(&args, "page_size")?.unwrap_or(25);
        if !(1..=10_000).contains(&page) {
            return Err(McpError::Validation("page must be 1..=10000".to_string()));
        }
        if !(1..=100).contains(&page_size) {
            return Err(McpError::Validation(
                "page_size must be 1..=100".to_string(),
            ));
        }
        query.push(("page".to_string(), page.to_string()));
        query.push(("page_size".to_string(), page_size.to_string()));

        let raw = self
            .0
            .request(Method::GET, "/api/documents/", &query, None)
            .await?;
        Ok(project_results_page(
            raw,
            &[
                "id",
                "title",
                "correspondent",
                "document_type",
                "storage_path",
                "tags",
                "created",
                "created_date",
                "modified",
                "added",
                "archive_serial_number",
                "original_file_name",
                "archived_file_name",
                "page_count",
                "mime_type",
                "owner",
                "notes.{note,created}",
                "custom_fields.{field,value}",
                "__search_hit__.{score,rank,highlights,note_highlights}",
            ],
        ))
    }
}

// 2. get_document
struct GetDocumentTool(Arc<PaperlessClient>);

#[async_trait]
impl ToolHandler for GetDocumentTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_document".to_string(),
            description:
                "Fetch metadata and OCR content for a single Paperless-ngx document by ID."
                    .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "document_id": { "type": "integer", "minimum": 1 }
                },
                "required": ["document_id"]
            }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let id = req_pos_id(&args, "document_id")?;
        let path = format!("/api/documents/{id}/");
        let raw = self.0.request(Method::GET, &path, &[], None).await?;
        Ok(project(
            raw,
            &[
                "id",
                "title",
                "content",
                "correspondent",
                "document_type",
                "storage_path",
                "tags",
                "created",
                "created_date",
                "modified",
                "added",
                "archive_serial_number",
                "original_file_name",
                "archived_file_name",
                "page_count",
                "mime_type",
                "owner",
                "notes.{id,note,created}",
                "notes.user.{id,username}",
                "custom_fields.{field,value}",
            ],
        ))
    }
}

// Simple paginated list helper macro for tags/correspondents/document_types/storage_paths/saved_views
macro_rules! paperless_list_tool {
    ($struct_name:ident, $tool_name:literal, $desc:literal, $endpoint:literal, $fields:expr) => {
        struct $struct_name(Arc<PaperlessClient>);

        #[async_trait]
        impl ToolHandler for $struct_name {
            fn definition(&self) -> ToolDefinition {
                ToolDefinition {
                    name: $tool_name.to_string(),
                    description: $desc.to_string(),
                    input_schema: json!({
                        "type": "object",
                        "properties": {
                            "page": { "type": "integer", "minimum": 1 },
                            "page_size": { "type": "integer", "minimum": 1, "maximum": 100 }
                        }
                    }),
                    annotations: ToolAnnotations::read_only(),
                }
            }

            async fn call(&self, args: Value) -> Result<Value, McpError> {
                let page = opt_i64(&args, "page")?.unwrap_or(1);
                let page_size = opt_i64(&args, "page_size")?.unwrap_or(50);
                if !(1..=10_000).contains(&page) {
                    return Err(McpError::Validation("page must be 1..=10000".to_string()));
                }
                if !(1..=100).contains(&page_size) {
                    return Err(McpError::Validation("page_size must be 1..=100".to_string()));
                }
                let query = vec![
                    ("page".to_string(), page.to_string()),
                    ("page_size".to_string(), page_size.to_string()),
                ];
                let raw = self.0.request(Method::GET, $endpoint, &query, None).await?;
                Ok(project_results_page(raw, $fields))
            }
        }
    };
}

// 3..7
paperless_list_tool!(
    ListTagsTool,
    "list_tags",
    "List Paperless-ngx tags with document counts and colors.",
    "/api/tags/",
    &[
        "id",
        "name",
        "slug",
        "color",
        "text_color",
        "match",
        "matching_algorithm",
        "is_insensitive",
        "is_inbox_tag",
        "document_count",
        "owner",
        "parent",
        "children.**",
    ]
);
paperless_list_tool!(
    ListCorrespondentsTool,
    "list_correspondents",
    "List Paperless-ngx correspondents.",
    "/api/correspondents/",
    &[
        "id",
        "name",
        "slug",
        "match",
        "matching_algorithm",
        "is_insensitive",
        "document_count",
        "last_correspondence",
        "owner",
    ]
);
paperless_list_tool!(
    ListDocumentTypesTool,
    "list_document_types",
    "List Paperless-ngx document types.",
    "/api/document_types/",
    &[
        "id",
        "name",
        "slug",
        "match",
        "matching_algorithm",
        "is_insensitive",
        "document_count",
        "owner",
    ]
);
paperless_list_tool!(
    ListStoragePathsTool,
    "list_storage_paths",
    "List Paperless-ngx storage paths.",
    "/api/storage_paths/",
    &[
        "id",
        "name",
        "slug",
        "path",
        "match",
        "matching_algorithm",
        "is_insensitive",
        "document_count",
        "owner",
    ]
);
paperless_list_tool!(
    ListSavedViewsTool,
    "list_saved_views",
    "List Paperless-ngx saved views.",
    "/api/saved_views/",
    &[
        "id",
        "name",
        "show_on_dashboard",
        "show_in_sidebar",
        "sort_field",
        "sort_reverse",
        "filter_rules.{rule_type,value}",
        "page_size",
        "display_mode",
        "display_fields",
        "owner",
    ]
);

// 8. get_statistics
struct GetStatisticsTool(Arc<PaperlessClient>);

#[async_trait]
impl ToolHandler for GetStatisticsTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_statistics".to_string(),
            description: "Fetch Paperless-ngx archive statistics (documents total, inbox count, character count)."
                .to_string(),
            input_schema: json!({ "type": "object", "properties": {} }),
            annotations: ToolAnnotations::read_only(),
        }
    }

    async fn call(&self, _args: Value) -> Result<Value, McpError> {
        let raw = self
            .0
            .request(Method::GET, "/api/statistics/", &[], None)
            .await?;
        Ok(project(
            raw,
            &[
                "documents_total",
                "documents_inbox",
                "inbox_tag",
                "inbox_tags",
                "document_file_type_counts.{mime_type,mime_type_count}",
                "correspondent_count",
                "tag_count",
                "document_type_count",
                "storage_path_count",
                "character_count",
                "current_asn",
            ],
        ))
    }
}

// 9. update_document_metadata (write, idempotent)
struct UpdateDocumentMetadataTool(Arc<PaperlessClient>);

#[async_trait]
impl ToolHandler for UpdateDocumentMetadataTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "update_document_metadata".to_string(),
            description: "Update metadata fields (title, correspondent, document_type, storage_path, archive_serial_number) on a document."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "document_id": { "type": "integer", "minimum": 1 },
                    "title": { "type": "string" },
                    "correspondent_id": { "type": "integer", "minimum": 1 },
                    "document_type_id": { "type": "integer", "minimum": 1 },
                    "storage_path_id": { "type": "integer", "minimum": 1 },
                    "archive_serial_number": { "type": "integer", "minimum": 0 }
                },
                "required": ["document_id"]
            }),
            annotations: ToolAnnotations::write_idempotent(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let doc_id = req_pos_id(&args, "document_id")?;
        let mut patch = Map::new();

        if let Some(title) = opt_str(&args, "title")? {
            let clean = validate_no_control_chars(title.trim(), "title", 256)?;
            if clean.is_empty() {
                return Err(McpError::Validation("title must not be empty".to_string()));
            }
            patch.insert("title".to_string(), Value::String(clean));
        }
        if let Some(cid) = opt_i64(&args, "correspondent_id")? {
            patch.insert(
                "correspondent".to_string(),
                json!(validate_positive_i64(cid, "correspondent_id")?),
            );
        }
        if let Some(dtid) = opt_i64(&args, "document_type_id")? {
            patch.insert(
                "document_type".to_string(),
                json!(validate_positive_i64(dtid, "document_type_id")?),
            );
        }
        if let Some(spid) = opt_i64(&args, "storage_path_id")? {
            patch.insert(
                "storage_path".to_string(),
                json!(validate_positive_i64(spid, "storage_path_id")?),
            );
        }
        if let Some(asn) = opt_i64(&args, "archive_serial_number")? {
            if asn < 0 {
                return Err(McpError::Validation(
                    "archive_serial_number must be >= 0".to_string(),
                ));
            }
            patch.insert("archive_serial_number".to_string(), json!(asn));
        }

        if patch.is_empty() {
            return Err(McpError::Validation(
                "At least one metadata field must be provided".to_string(),
            ));
        }

        let path = format!("/api/documents/{doc_id}/");
        let target = doc_id.to_string();
        let old = old_value(async {
            let now = self.0.request(Method::GET, &path, &[], None).await.ok()?;
            let field = |key: &String| Some((key.clone(), now.get(key)?.clone()));
            patch
                .keys()
                .map(field)
                .collect::<Option<Map<_, _>>>()
                .map(Value::Object)
        })
        .await;
        let payload = Value::Object(patch);
        let change = json!({ "old": old, "new": payload });
        let ticket = self
            .0
            .audit()
            .intent(
                "update_document_metadata",
                &target,
                "patch_document",
                change,
            )
            .await?;
        let res = self
            .0
            .request(Method::PATCH, &path, &[], Some(&payload))
            .await;
        ticket.done(&res, Value::Null).await;
        res
    }
}

// 10. assign_document_tags (write, idempotent)
/// A new tag goes out with all others, so a call must not read the tags while another writes them.
static TAGS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct AssignDocumentTagsTool(Arc<PaperlessClient>);

#[async_trait]
impl ToolHandler for AssignDocumentTagsTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "assign_document_tags".to_string(),
            description: "Assign tags to a document (mode: 'add', 'remove', or 'set').".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "document_id": { "type": "integer", "minimum": 1 },
                    "tag_ids": { "type": "array", "items": { "type": "integer", "minimum": 1 } },
                    "mode": { "type": "string", "enum": ["add", "remove", "set"], "default": "add" }
                },
                "required": ["document_id", "tag_ids"]
            }),
            annotations: ToolAnnotations::write_idempotent(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let doc_id = req_pos_id(&args, "document_id")?;
        let tag_ids = opt_pos_id_array(&args, "tag_ids")?
            .ok_or_else(|| McpError::Validation("tag_ids is required".to_string()))?;
        let mode = opt_str(&args, "mode")?.unwrap_or("add");
        if !matches!(mode, "add" | "remove" | "set") {
            return Err(McpError::Validation(
                "mode must be 'add', 'remove', or 'set'".to_string(),
            ));
        }

        let path = format!("/api/documents/{doc_id}/");
        let _turn = TAGS.lock().await;
        let old_tags: Value;
        let final_tags: Vec<i64> = if mode == "set" {
            old_tags = old_value(async {
                let now = self.0.request(Method::GET, &path, &[], None).await.ok()?;
                now.get("tags").cloned()
            })
            .await;
            let mut v = tag_ids.clone();
            v.sort_unstable();
            v.dedup();
            v
        } else {
            let existing = self.0.request(Method::GET, &path, &[], None).await?;
            old_tags = existing.get("tags").cloned().unwrap_or_default();
            // The call below replaces all tags, so it needs the ones that are there.
            let mut current: Vec<i64> = serde_json::from_value(old_tags.clone()).map_err(|_| {
                McpError::Internal("the current tags are not readable, nothing was sent".into())
            })?;
            if mode == "add" {
                current.extend(tag_ids.iter().copied());
                current.sort_unstable();
                current.dedup();
            } else {
                current.retain(|id| !tag_ids.contains(id));
            }
            current
        };

        let payload = json!({ "tags": final_tags });
        let target = doc_id.to_string();
        let change = json!({
            "old": { "tags": old_tags },
            "new": payload,
            "mode": mode,
        });
        let ticket = self
            .0
            .audit()
            .intent(
                "assign_document_tags",
                &target,
                "patch_document_tags",
                change,
            )
            .await?;
        let res = self
            .0
            .request(Method::PATCH, &path, &[], Some(&payload))
            .await;
        ticket.done(&res, Value::Null).await;
        res
    }
}

// 11. create_tag (write, control)
struct CreateTagTool(Arc<PaperlessClient>);

#[async_trait]
impl ToolHandler for CreateTagTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "create_tag".to_string(),
            description: "Create a new Paperless-ngx tag with optional hex color and inbox flag."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "color": { "type": "string", "description": "Hex color e.g. '#2b6cb0'" },
                    "is_inbox_tag": { "type": "boolean" }
                },
                "required": ["name"]
            }),
            annotations: ToolAnnotations::control(),
        }
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        let name = validate_no_control_chars(req_str(&args, "name")?.trim(), "name", 128)?;
        if name.is_empty() {
            return Err(McpError::Validation("name must not be empty".to_string()));
        }
        let mut body = Map::new();
        body.insert("name".to_string(), Value::String(name.clone()));
        if let Some(color) = opt_str(&args, "color")? {
            body.insert(
                "color".to_string(),
                Value::String(validate_hex_color(color)?),
            );
        }
        if let Some(inbox) = args.get("is_inbox_tag") {
            let b = inbox.as_bool().ok_or_else(|| {
                McpError::Validation("is_inbox_tag must be a boolean".to_string())
            })?;
            body.insert("is_inbox_tag".to_string(), Value::Bool(b));
        }

        let payload = Value::Object(body);
        let change = json!({ "old": Value::Null, "new": payload });
        let ticket = self
            .0
            .audit()
            .intent("create_tag", &name, "post_tag", change)
            .await?;
        let res = self
            .0
            .request(Method::POST, "/api/tags/", &[], Some(&payload))
            .await;
        ticket.done(&res, Value::Null).await;
        res
    }
}

pub fn register_all(registry: &mut ToolRegistry, client: Arc<PaperlessClient>) {
    registry.register(SearchDocumentsTool(Arc::clone(&client)));
    registry.register(GetDocumentTool(Arc::clone(&client)));
    registry.register(ListTagsTool(Arc::clone(&client)));
    registry.register(ListCorrespondentsTool(Arc::clone(&client)));
    registry.register(ListDocumentTypesTool(Arc::clone(&client)));
    registry.register(ListStoragePathsTool(Arc::clone(&client)));
    registry.register(ListSavedViewsTool(Arc::clone(&client)));
    registry.register(GetStatisticsTool(Arc::clone(&client)));
    registry.register(UpdateDocumentMetadataTool(Arc::clone(&client)));
    registry.register(AssignDocumentTagsTool(Arc::clone(&client)));
    registry.register(CreateTagTool(client));
}
