use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use mcp_core::error::McpError;
use mcp_core::protocol::{ToolAnnotations, ToolDefinition, ToolHandler, ToolRegistry};
use mcp_core::validate::{clamp_pagination, validate_no_control_chars, validate_positive_i64};
use regex::Regex;
use serde_json::{json, Value};

use crate::client::HetznerReadOnlyClient;

const ALLOWED_METRIC_TYPES: &[&str] = &["cpu", "disk", "network", "cpu,disk,network"];
const ALLOWED_IMAGE_TYPES: &[&str] = &["system", "app", "snapshot", "backup"];
const ALLOWED_ACTION_STATUSES: &[&str] = &["running", "success", "error"];

fn re_sort() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z_]+:(asc|desc)$").expect("valid regex"))
}

fn opt_filter(args: &Value, key: &str, max_len: usize) -> Result<Option<String>, McpError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let v = validate_no_control_chars(s, key, max_len)?;
            if v.is_empty() {
                Ok(None)
            } else {
                Ok(Some(v))
            }
        }
        Some(_) => Err(McpError::Validation(format!("'{key}' must be a string"))),
    }
}

fn opt_i64(args: &Value, key: &str) -> Result<Option<i64>, McpError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_i64()
            .map(Some)
            .ok_or_else(|| McpError::Validation(format!("'{key}' must be an integer"))),
    }
}

fn req_positive_id(args: &Value, key: &str) -> Result<i64, McpError> {
    let raw = args
        .get(key)
        .and_then(|v| v.as_i64())
        .ok_or_else(|| McpError::Validation(format!("Missing required integer '{key}'")))?;
    validate_positive_i64(raw, key)
}

fn pagination_params(args: &Value) -> Result<Vec<(String, String)>, McpError> {
    let page = opt_i64(args, "page")?.unwrap_or(1);
    let per_page = opt_i64(args, "per_page")?.unwrap_or(25);
    let (p, pp) = clamp_pagination(page, per_page, 50)?;
    Ok(vec![
        ("page".to_string(), p.to_string()),
        ("per_page".to_string(), pp.to_string()),
    ])
}

fn push_opt(params: &mut Vec<(String, String)>, key: &str, val: Option<String>) {
    if let Some(v) = val {
        params.push((key.to_string(), v));
    }
}

type ToolFn =
    fn(
        Arc<HetznerReadOnlyClient>,
        Value,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, McpError>> + Send>>;

struct HetznerTool {
    client: Arc<HetznerReadOnlyClient>,
    def: ToolDefinition,
    handler: ToolFn,
}

#[async_trait]
impl ToolHandler for HetznerTool {
    fn definition(&self) -> ToolDefinition {
        self.def.clone()
    }

    async fn call(&self, args: Value) -> Result<Value, McpError> {
        (self.handler)(Arc::clone(&self.client), args).await
    }
}

fn register_ro(
    reg: &mut ToolRegistry,
    client: &Arc<HetznerReadOnlyClient>,
    name: &str,
    description: &str,
    input_schema: Value,
    handler: ToolFn,
) {
    reg.register(HetznerTool {
        client: Arc::clone(client),
        def: ToolDefinition {
            name: name.to_string(),
            description: description.to_string(),
            input_schema,
            annotations: ToolAnnotations::read_only(),
        },
        handler,
    });
}

/// Register all 14 strictly GET-only Hetzner Cloud tools.
pub fn register_all(reg: &mut ToolRegistry, client: Arc<HetznerReadOnlyClient>) {
    // 1. list_servers
    register_ro(
        reg,
        &client,
        "list_servers",
        "List Hetzner Cloud servers with optional name, label_selector, and status filters.",
        json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "label_selector": { "type": "string" },
                "status": { "type": "string" },
                "page": { "type": "integer", "default": 1, "minimum": 1 },
                "per_page": { "type": "integer", "default": 25, "minimum": 1, "maximum": 50 }
            }
        }),
        |c, args| {
            Box::pin(async move {
                let mut params = pagination_params(&args)?;
                push_opt(&mut params, "name", opt_filter(&args, "name", 128)?);
                push_opt(
                    &mut params,
                    "label_selector",
                    opt_filter(&args, "label_selector", 256)?,
                );
                push_opt(&mut params, "status", opt_filter(&args, "status", 64)?);
                c.get("/servers", Some(&params)).await
            })
        },
    );

    // 2. get_server
    register_ro(
        reg,
        &client,
        "get_server",
        "Get detailed information for a specific Hetzner Cloud server by ID.",
        json!({
            "type": "object",
            "properties": { "server_id": { "type": "integer", "minimum": 1 } },
            "required": ["server_id"]
        }),
        |c, args| {
            Box::pin(async move {
                let sid = req_positive_id(&args, "server_id")?;
                c.get(&format!("/servers/{sid}"), None).await
            })
        },
    );

    // 3. get_server_metrics
    register_ro(
        reg,
        &client,
        "get_server_metrics",
        "Get CPU, disk, and/or network metrics for a Hetzner Cloud server.",
        json!({
            "type": "object",
            "properties": {
                "server_id": { "type": "integer", "minimum": 1 },
                "metric_type": { "type": "string", "enum": ["cpu", "disk", "network", "cpu,disk,network"], "default": "cpu,disk,network" },
                "start": { "type": "string" },
                "end": { "type": "string" },
                "step": { "type": "integer", "minimum": 1 }
            },
            "required": ["server_id"]
        }),
        |c, args| {
            Box::pin(async move {
                let sid = req_positive_id(&args, "server_id")?;
                let mtype = opt_filter(&args, "metric_type", 32)?
                    .unwrap_or_else(|| "cpu,disk,network".to_string());
                if !ALLOWED_METRIC_TYPES.contains(&mtype.as_str()) {
                    return Err(McpError::Validation(format!(
                        "metric_type must be one of {ALLOWED_METRIC_TYPES:?}"
                    )));
                }
                let mut params = vec![("type".to_string(), mtype)];
                push_opt(&mut params, "start", opt_filter(&args, "start", 64)?);
                push_opt(&mut params, "end", opt_filter(&args, "end", 64)?);
                if let Some(step) = opt_i64(&args, "step")? {
                    let s = validate_positive_i64(step, "step")?;
                    params.push(("step".to_string(), s.to_string()));
                }
                c.get(&format!("/servers/{sid}/metrics"), Some(&params))
                    .await
            })
        },
    );

    // 4. list_firewalls
    register_ro(
        reg,
        &client,
        "list_firewalls",
        "List Hetzner Cloud firewalls and their rules.",
        json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "label_selector": { "type": "string" },
                "page": { "type": "integer", "default": 1, "minimum": 1 },
                "per_page": { "type": "integer", "default": 25, "minimum": 1, "maximum": 50 }
            }
        }),
        |c, args| {
            Box::pin(async move {
                let mut params = pagination_params(&args)?;
                push_opt(&mut params, "name", opt_filter(&args, "name", 128)?);
                push_opt(
                    &mut params,
                    "label_selector",
                    opt_filter(&args, "label_selector", 256)?,
                );
                c.get("/firewalls", Some(&params)).await
            })
        },
    );

    // 5. get_firewall
    register_ro(
        reg,
        &client,
        "get_firewall",
        "Get detailed rules and applied resources for a specific Hetzner Cloud firewall.",
        json!({
            "type": "object",
            "properties": { "firewall_id": { "type": "integer", "minimum": 1 } },
            "required": ["firewall_id"]
        }),
        |c, args| {
            Box::pin(async move {
                let fid = req_positive_id(&args, "firewall_id")?;
                c.get(&format!("/firewalls/{fid}"), None).await
            })
        },
    );

    // 6. list_networks
    register_ro(
        reg,
        &client,
        "list_networks",
        "List Hetzner Cloud private networks.",
        json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "label_selector": { "type": "string" },
                "page": { "type": "integer", "default": 1, "minimum": 1 },
                "per_page": { "type": "integer", "default": 25, "minimum": 1, "maximum": 50 }
            }
        }),
        |c, args| {
            Box::pin(async move {
                let mut params = pagination_params(&args)?;
                push_opt(&mut params, "name", opt_filter(&args, "name", 128)?);
                push_opt(
                    &mut params,
                    "label_selector",
                    opt_filter(&args, "label_selector", 256)?,
                );
                c.get("/networks", Some(&params)).await
            })
        },
    );

    // 7. list_volumes
    register_ro(
        reg,
        &client,
        "list_volumes",
        "List Hetzner Cloud block storage volumes.",
        json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "label_selector": { "type": "string" },
                "status": { "type": "string" },
                "page": { "type": "integer", "default": 1, "minimum": 1 },
                "per_page": { "type": "integer", "default": 25, "minimum": 1, "maximum": 50 }
            }
        }),
        |c, args| {
            Box::pin(async move {
                let mut params = pagination_params(&args)?;
                push_opt(&mut params, "name", opt_filter(&args, "name", 128)?);
                push_opt(
                    &mut params,
                    "label_selector",
                    opt_filter(&args, "label_selector", 256)?,
                );
                push_opt(&mut params, "status", opt_filter(&args, "status", 64)?);
                c.get("/volumes", Some(&params)).await
            })
        },
    );

    // 8. list_floating_ips
    register_ro(
        reg,
        &client,
        "list_floating_ips",
        "List Hetzner Cloud floating IPs.",
        json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "label_selector": { "type": "string" },
                "page": { "type": "integer", "default": 1, "minimum": 1 },
                "per_page": { "type": "integer", "default": 25, "minimum": 1, "maximum": 50 }
            }
        }),
        |c, args| {
            Box::pin(async move {
                let mut params = pagination_params(&args)?;
                push_opt(&mut params, "name", opt_filter(&args, "name", 128)?);
                push_opt(
                    &mut params,
                    "label_selector",
                    opt_filter(&args, "label_selector", 256)?,
                );
                c.get("/floating_ips", Some(&params)).await
            })
        },
    );

    // 9. list_primary_ips
    register_ro(
        reg,
        &client,
        "list_primary_ips",
        "List Hetzner Cloud primary IPs.",
        json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "label_selector": { "type": "string" },
                "ip": { "type": "string" },
                "page": { "type": "integer", "default": 1, "minimum": 1 },
                "per_page": { "type": "integer", "default": 25, "minimum": 1, "maximum": 50 }
            }
        }),
        |c, args| {
            Box::pin(async move {
                let mut params = pagination_params(&args)?;
                push_opt(&mut params, "name", opt_filter(&args, "name", 128)?);
                push_opt(
                    &mut params,
                    "label_selector",
                    opt_filter(&args, "label_selector", 256)?,
                );
                push_opt(&mut params, "ip", opt_filter(&args, "ip", 64)?);
                c.get("/primary_ips", Some(&params)).await
            })
        },
    );

    // 10. list_images
    register_ro(
        reg,
        &client,
        "list_images",
        "List Hetzner Cloud images, snapshots, and backups.",
        json!({
            "type": "object",
            "properties": {
                "image_type": { "type": "string", "enum": ["system", "app", "snapshot", "backup"] },
                "name": { "type": "string" },
                "label_selector": { "type": "string" },
                "status": { "type": "string" },
                "page": { "type": "integer", "default": 1, "minimum": 1 },
                "per_page": { "type": "integer", "default": 25, "minimum": 1, "maximum": 50 }
            }
        }),
        |c, args| {
            Box::pin(async move {
                let mut params = pagination_params(&args)?;
                if let Some(it) = opt_filter(&args, "image_type", 32)? {
                    if !ALLOWED_IMAGE_TYPES.contains(&it.as_str()) {
                        return Err(McpError::Validation(format!(
                            "image_type must be one of {ALLOWED_IMAGE_TYPES:?}"
                        )));
                    }
                    params.push(("type".to_string(), it));
                }
                push_opt(&mut params, "name", opt_filter(&args, "name", 128)?);
                push_opt(
                    &mut params,
                    "label_selector",
                    opt_filter(&args, "label_selector", 256)?,
                );
                push_opt(&mut params, "status", opt_filter(&args, "status", 64)?);
                c.get("/images", Some(&params)).await
            })
        },
    );

    // 11. list_ssh_keys
    register_ro(
        reg,
        &client,
        "list_ssh_keys",
        "List SSH keys registered in Hetzner Cloud.",
        json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "fingerprint": { "type": "string" },
                "label_selector": { "type": "string" },
                "page": { "type": "integer", "default": 1, "minimum": 1 },
                "per_page": { "type": "integer", "default": 25, "minimum": 1, "maximum": 50 }
            }
        }),
        |c, args| {
            Box::pin(async move {
                let mut params = pagination_params(&args)?;
                push_opt(&mut params, "name", opt_filter(&args, "name", 128)?);
                push_opt(
                    &mut params,
                    "fingerprint",
                    opt_filter(&args, "fingerprint", 128)?,
                );
                push_opt(
                    &mut params,
                    "label_selector",
                    opt_filter(&args, "label_selector", 256)?,
                );
                c.get("/ssh_keys", Some(&params)).await
            })
        },
    );

    // 12. list_actions
    register_ro(
        reg,
        &client,
        "list_actions",
        "List recent Hetzner Cloud actions (operations log).",
        json!({
            "type": "object",
            "properties": {
                "status": { "type": "string", "enum": ["running", "success", "error"] },
                "sort": { "type": "string", "default": "started:desc" },
                "page": { "type": "integer", "default": 1, "minimum": 1 },
                "per_page": { "type": "integer", "default": 25, "minimum": 1, "maximum": 50 }
            }
        }),
        |c, args| {
            Box::pin(async move {
                let mut params = pagination_params(&args)?;
                if let Some(st) = opt_filter(&args, "status", 32)? {
                    if !ALLOWED_ACTION_STATUSES.contains(&st.as_str()) {
                        return Err(McpError::Validation(format!(
                            "status must be one of {ALLOWED_ACTION_STATUSES:?}"
                        )));
                    }
                    params.push(("status".to_string(), st));
                }
                let sort =
                    opt_filter(&args, "sort", 64)?.unwrap_or_else(|| "started:desc".to_string());
                if !re_sort().is_match(&sort) {
                    return Err(McpError::Validation(
                        "Invalid sort parameter: expected '<field>:<asc|desc>'".to_string(),
                    ));
                }
                params.push(("sort".to_string(), sort));
                c.get("/actions", Some(&params)).await
            })
        },
    );

    // 13. list_locations
    register_ro(
        reg,
        &client,
        "list_locations",
        "List Hetzner Cloud datacenter locations.",
        json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "page": { "type": "integer", "default": 1, "minimum": 1 },
                "per_page": { "type": "integer", "default": 25, "minimum": 1, "maximum": 50 }
            }
        }),
        |c, args| {
            Box::pin(async move {
                let mut params = pagination_params(&args)?;
                push_opt(&mut params, "name", opt_filter(&args, "name", 128)?);
                c.get("/locations", Some(&params)).await
            })
        },
    );

    // 14. get_pricing
    register_ro(
        reg,
        &client,
        "get_pricing",
        "Get current Hetzner Cloud pricing for servers, traffic, volumes, IPs, and snapshots.",
        json!({"type": "object", "properties": {}}),
        |c, _args| Box::pin(async move { c.get("/pricing", None).await }),
    );
}
