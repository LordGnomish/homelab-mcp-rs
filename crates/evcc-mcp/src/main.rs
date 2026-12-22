use std::sync::Arc;

use evcc_mcp::client::{EvccClient, EvccHealthProbe};
use evcc_mcp::config::{EvccConfig, DEFAULT_PORT, SERVICE_NAME, SERVICE_VERSION};
use evcc_mcp::tools::register_tools;
use mcp_core::audit::AuditLogger;
use mcp_core::protocol::ToolRegistry;
use mcp_core::server::run_service;

#[tokio::main]
async fn main() {
    run_service(SERVICE_NAME, SERVICE_VERSION, DEFAULT_PORT, || {
        let evcc_config = EvccConfig::from_env()?;
        let client = EvccClient::new(evcc_config)?;
        let audit = AuditLogger::new(SERVICE_NAME);
        let mut registry = ToolRegistry::new();
        register_tools(&mut registry, client.clone(), audit);
        Ok::<_, mcp_core::error::McpError>((registry, Arc::new(EvccHealthProbe::new(client))))
    })
    .await;
}
