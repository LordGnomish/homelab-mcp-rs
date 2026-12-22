use std::sync::Arc;

use home_assistant_mcp::client::{HomeAssistantClient, HomeAssistantHealthProbe};
use home_assistant_mcp::config::{
    HomeAssistantConfig, DEFAULT_PORT, SERVICE_NAME, SERVICE_VERSION,
};
use home_assistant_mcp::tools::register_tools;
use mcp_core::audit::AuditLogger;
use mcp_core::protocol::ToolRegistry;
use mcp_core::server::run_service;

#[tokio::main]
async fn main() {
    run_service(SERVICE_NAME, SERVICE_VERSION, DEFAULT_PORT, || {
        let ha_config = HomeAssistantConfig::from_env()?;
        let client = HomeAssistantClient::new(ha_config)?;
        let audit = AuditLogger::new(SERVICE_NAME);
        let mut registry = ToolRegistry::new();
        register_tools(&mut registry, client.clone(), audit);
        Ok::<_, mcp_core::error::McpError>((
            registry,
            Arc::new(HomeAssistantHealthProbe::new(client)),
        ))
    })
    .await;
}
