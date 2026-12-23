mod read;
mod write;

use std::sync::Arc;

use mcp_core::protocol::ToolRegistry;

use crate::client::ProtonClient;

/// Register all 7 Proton Mail Bridge tools (4 read-only + 3 audited safe write tools;
/// 4 read-only tools when PROTON_READ_ONLY=true).
pub fn register_all(reg: &mut ToolRegistry, client: Arc<ProtonClient>) {
    read::register(reg, &client);
    if !client.is_read_only() {
        write::register(reg, &client);
    }
}
