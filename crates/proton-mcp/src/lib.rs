pub mod client;
pub mod config;
pub mod imap;
mod smtp;
pub mod tools;
pub mod validate;

use std::sync::Arc;

use mcp_core::approval::{with_page, ApprovalHub, ApprovalSettings};
use mcp_core::error::McpError;
use mcp_core::protocol::ToolRegistry;
use mcp_core::server::Parts;

use client::ProtonClient;

/// All that the program brings. With the settings of the approval page there are two more tools, and the page.
pub fn parts(client: ProtonClient, page: Option<ApprovalSettings>) -> Result<Parts, McpError> {
    let client = Arc::new(client);
    let mut registry = ToolRegistry::new();
    tools::register_all(&mut registry, Arc::clone(&client));
    let Some(settings) = page else {
        return Ok((registry, client, Box::new(|routes| routes)));
    };
    let hub = ApprovalHub::open(settings, client.clone(), client.audit.clone())?;
    let default_from = client.default_from().map(str::to_string);
    let desk = tools::Desk {
        hub: Arc::clone(&hub),
        default_from,
    };
    let desk = Arc::new(desk);
    tools::register_mail_status(&mut registry, &desk);
    tools::register_request_send(&mut registry, &desk);
    Ok((registry, client, Box::new(|routes| with_page(routes, hub))))
}
