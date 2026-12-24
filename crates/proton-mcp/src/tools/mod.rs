mod read;
mod write;

use std::sync::Arc;

use mcp_core::protocol::ToolRegistry;

use crate::client::ProtonClient;

/// Register Proton Mail Bridge tools. The core hides and refuses the write tools while the
/// server is read-only. `proton_request_send` is listed only when the approval page is configured.
pub fn register_all(reg: &mut ToolRegistry, client: Arc<ProtonClient>) {
    read::register(reg, &client);
    write::register(reg, &client);
}
