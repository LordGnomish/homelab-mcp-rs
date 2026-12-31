mod read;
mod write;

pub(crate) use write::{register_mail_status, register_request_send, Desk};

use std::sync::Arc;

use mcp_core::protocol::ToolRegistry;

use crate::client::ProtonClient;

/// Register all 8 Proton Mail Bridge tools (4 read-only + 4 audited write tools). The core hides
/// and refuses the write tools while the server is read-only.
pub fn register_all(reg: &mut ToolRegistry, client: Arc<ProtonClient>) {
    read::register(reg, &client);
    write::register(reg, &client);
}
