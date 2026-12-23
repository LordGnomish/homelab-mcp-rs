//! One table test covering every server with: not set, true, false, and a bad value.

use std::sync::Arc;

use tokio::sync::Mutex;

use mcp_core::audit::AuditLogger;
use mcp_core::protocol::{JsonRpcRequest, ToolRegistry};
use mcp_core::read_only::{enabled_for_service, ENV_NAME};
use serde_json::json;

static ENV_LOCK: Mutex<()> = Mutex::const_new(());

const LEGACY_NAMES: &[&str] = &[
    "PROXMOX_READ_ONLY",
    "HETZNER_READ_ONLY",
    "EVCC_READ_ONLY",
    "PROTON_READ_ONLY",
];

#[derive(Clone, Copy)]
enum SwitchValue {
    Unset,
    True,
    False,
    Bad,
}

impl SwitchValue {
    fn label(self) -> &'static str {
        match self {
            Self::Unset => "not set",
            Self::True => "true",
            Self::False => "false",
            Self::Bad => "maybe",
        }
    }
}

struct EnvGuard;

impl EnvGuard {
    fn apply(server: &ServerCase, switch: SwitchValue) -> Self {
        clear_switch_env();
        for (key, value) in server.extra_env {
            std::env::set_var(key, value);
        }
        match switch {
            SwitchValue::Unset => {}
            SwitchValue::True => std::env::set_var(ENV_NAME, "true"),
            SwitchValue::False => std::env::set_var(ENV_NAME, "false"),
            SwitchValue::Bad => std::env::set_var(ENV_NAME, "maybe"),
        }
        Self
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        clear_switch_env();
    }
}

fn clear_switch_env() {
    std::env::remove_var(ENV_NAME);
    for name in LEGACY_NAMES {
        std::env::remove_var(name);
    }
}

struct ServerCase {
    name: &'static str,
    write_tool: Option<&'static str>,
    extra_env: &'static [(&'static str, &'static str)],
    build: fn() -> Result<ToolRegistry, String>,
}

fn apply_core_switch(
    service_name: &str,
    mut registry: ToolRegistry,
) -> Result<ToolRegistry, String> {
    let read_only = enabled_for_service(service_name).map_err(|e| e.to_string())?;
    registry.set_read_only(read_only);
    Ok(registry)
}

fn build_unifi() -> Result<ToolRegistry, String> {
    let client = Arc::new(unifi_mcp::client::UniFiClient::from_env().map_err(|e| e.to_string())?);
    let mut registry = ToolRegistry::new();
    unifi_mcp::tools::register_all(&mut registry, client);
    apply_core_switch("unifi-mcp", registry)
}

fn build_home_assistant() -> Result<ToolRegistry, String> {
    let config =
        home_assistant_mcp::config::HomeAssistantConfig::from_env().map_err(|e| e.to_string())?;
    let client =
        home_assistant_mcp::client::HomeAssistantClient::new(config).map_err(|e| e.to_string())?;
    let audit = AuditLogger::new("home-assistant-mcp");
    let mut registry = ToolRegistry::new();
    home_assistant_mcp::tools::register_tools(&mut registry, client, audit);
    apply_core_switch("home-assistant-mcp", registry)
}

fn build_nextcloud() -> Result<ToolRegistry, String> {
    let client =
        Arc::new(nextcloud_mcp::client::NextcloudClient::from_env().map_err(|e| e.to_string())?);
    let mut registry = ToolRegistry::new();
    nextcloud_mcp::tools::register_all(&mut registry, client);
    apply_core_switch("nextcloud-mcp", registry)
}

fn build_adguard() -> Result<ToolRegistry, String> {
    let client =
        Arc::new(adguard_mcp::client::AdGuardClient::from_env().map_err(|e| e.to_string())?);
    let mut registry = ToolRegistry::new();
    adguard_mcp::tools::register_all(&mut registry, client);
    apply_core_switch("adguard-mcp", registry)
}

fn build_paperless() -> Result<ToolRegistry, String> {
    let client =
        Arc::new(paperless_mcp::client::PaperlessClient::from_env().map_err(|e| e.to_string())?);
    let mut registry = ToolRegistry::new();
    paperless_mcp::tools::register_all(&mut registry, client);
    apply_core_switch("paperless-mcp", registry)
}

fn build_immich() -> Result<ToolRegistry, String> {
    let client = Arc::new(immich_mcp::client::ImmichClient::from_env().map_err(|e| e.to_string())?);
    let mut registry = ToolRegistry::new();
    immich_mcp::tools::register_all(&mut registry, client);
    apply_core_switch("immich-mcp", registry)
}

fn build_proxmox() -> Result<ToolRegistry, String> {
    let client =
        Arc::new(proxmox_mcp::client::ProxmoxClient::from_env().map_err(|e| e.to_string())?);
    let mut registry = ToolRegistry::new();
    proxmox_mcp::tools::register_all(&mut registry, client);
    apply_core_switch("proxmox-mcp", registry)
}

fn build_hetzner() -> Result<ToolRegistry, String> {
    let client =
        Arc::new(hetzner_mcp::client::HetznerClient::from_env().map_err(|e| e.to_string())?);
    let mut registry = ToolRegistry::new();
    hetzner_mcp::tools::register_all(&mut registry, client);
    apply_core_switch("hetzner-mcp", registry)
}

fn build_evcc() -> Result<ToolRegistry, String> {
    let config = evcc_mcp::config::EvccConfig::from_env().map_err(|e| e.to_string())?;
    let client = evcc_mcp::client::EvccClient::new(config).map_err(|e| e.to_string())?;
    let audit = AuditLogger::new("evcc-mcp");
    let mut registry = ToolRegistry::new();
    evcc_mcp::tools::register_tools(&mut registry, client, audit);
    apply_core_switch("evcc-mcp", registry)
}

fn build_proton() -> Result<ToolRegistry, String> {
    let client = Arc::new(proton_mcp::client::ProtonClient::from_env().map_err(|e| e.to_string())?);
    let mut registry = ToolRegistry::new();
    proton_mcp::tools::register_all(&mut registry, client);
    apply_core_switch("proton-mcp", registry)
}

fn build_teslamate() -> Result<ToolRegistry, String> {
    let client =
        Arc::new(teslamate_mcp::client::TeslaMateClient::from_env().map_err(|e| e.to_string())?);
    let mut registry = ToolRegistry::new();
    teslamate_mcp::tools::register_all(&mut registry, client);
    apply_core_switch("teslamate-mcp", registry)
}

fn build_metrics() -> Result<ToolRegistry, String> {
    let client =
        Arc::new(metrics_mcp::client::MetricsClient::from_env().map_err(|e| e.to_string())?);
    let mut registry = ToolRegistry::new();
    metrics_mcp::tools::register_all(&mut registry, client);
    apply_core_switch("metrics-mcp", registry)
}

const SERVERS: &[ServerCase] = &[
    ServerCase {
        name: "unifi-mcp",
        write_tool: Some("create_firewall_policy"),
        extra_env: &[
            ("UNIFI_LOCAL_BASE_URL", "https://192.0.2.1"),
            ("UNIFI_LOCAL_API_KEY", "example-unifi-key"),
        ],
        build: build_unifi,
    },
    ServerCase {
        name: "home-assistant-mcp",
        write_tool: Some("call_service"),
        extra_env: &[
            ("HOME_ASSISTANT_URL", "http://192.0.2.21:8123"),
            ("HOME_ASSISTANT_TOKEN", "example-ha-token"),
        ],
        build: build_home_assistant,
    },
    ServerCase {
        name: "nextcloud-mcp",
        write_tool: Some("create_folder"),
        extra_env: &[
            ("NEXTCLOUD_BASE_URL", "https://cloud.example.com"),
            ("NEXTCLOUD_USERNAME", "alice"),
            ("NEXTCLOUD_APP_PASSWORD", "example-app-password"),
        ],
        build: build_nextcloud,
    },
    ServerCase {
        name: "adguard-mcp",
        write_tool: Some("add_rewrite"),
        extra_env: &[
            ("ADGUARD_BASE_URL", "http://192.0.2.53:3000"),
            ("ADGUARD_USERNAME", "example-user"),
            ("ADGUARD_PASSWORD", "example-password"),
        ],
        build: build_adguard,
    },
    ServerCase {
        name: "paperless-mcp",
        write_tool: Some("create_tag"),
        extra_env: &[
            ("PAPERLESS_BASE_URL", "http://192.0.2.20:8000"),
            ("PAPERLESS_API_TOKEN", "example-paperless-token"),
        ],
        build: build_paperless,
    },
    ServerCase {
        name: "immich-mcp",
        write_tool: Some("create_album"),
        extra_env: &[
            ("IMMICH_BASE_URL", "http://192.0.2.30:2283"),
            ("IMMICH_API_KEY", "example-immich-key"),
        ],
        build: build_immich,
    },
    ServerCase {
        name: "proxmox-mcp",
        write_tool: Some("proxmox_vm_power"),
        extra_env: &[
            ("PROXMOX_BASE_URL", "https://192.0.2.10:8006"),
            ("PROXMOX_API_TOKEN_ID", "mcp@pve!monitor"),
            (
                "PROXMOX_API_TOKEN_SECRET",
                "00000000-0000-0000-0000-000000000000",
            ),
        ],
        build: build_proxmox,
    },
    ServerCase {
        name: "hetzner-mcp",
        write_tool: Some("delete_server"),
        extra_env: &[("HETZNER_API_TOKEN", "example-hetzner-token")],
        build: build_hetzner,
    },
    ServerCase {
        name: "evcc-mcp",
        write_tool: Some("set_loadpoint_mode"),
        extra_env: &[("EVCC_BASE_URL", "http://192.0.2.20:7070")],
        build: build_evcc,
    },
    ServerCase {
        name: "proton-mcp",
        write_tool: Some("proton_create_draft"),
        extra_env: &[
            ("PROTON_BRIDGE_HOST", "127.0.0.1"),
            ("PROTON_BRIDGE_USERNAME", "bridge-user@example.com"),
            ("PROTON_BRIDGE_PASSWORD", "example-bridge-password"),
            (
                "PROTON_BRIDGE_CERT_SHA256",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
        ],
        build: build_proton,
    },
    ServerCase {
        name: "teslamate-mcp",
        write_tool: None,
        extra_env: &[(
            "TESLAMATE_DATABASE_URL",
            "postgres://teslamate_ro:example@127.0.0.1:5432/teslamate",
        )],
        build: build_teslamate,
    },
    ServerCase {
        name: "metrics-mcp",
        write_tool: None,
        extra_env: &[("PROMETHEUS_BASE_URL", "http://192.0.2.40:9090")],
        build: build_metrics,
    },
];

fn listed_write_tools(registry: &ToolRegistry) -> Vec<String> {
    registry
        .list()
        .into_iter()
        .filter(|def| !def.annotations.read_only_hint)
        .map(|def| def.name)
        .collect()
}

#[tokio::test]
async fn read_only_switch_table_covers_every_server() {
    let _lock = ENV_LOCK.lock().await;

    for server in SERVERS {
        for switch in [
            SwitchValue::Unset,
            SwitchValue::True,
            SwitchValue::False,
            SwitchValue::Bad,
        ] {
            let _guard = EnvGuard::apply(server, switch);

            if matches!(switch, SwitchValue::Bad) {
                assert!(
                    enabled_for_service(server.name).is_err(),
                    "{}: bad MCP_READ_ONLY value must stop the start",
                    server.name
                );
                assert!(
                    (server.build)().is_err(),
                    "{}: bad MCP_READ_ONLY value must stop registry construction",
                    server.name
                );
                continue;
            }

            let registry = (server.build)().unwrap_or_else(|e| {
                panic!("{} / {}: start failed: {e}", server.name, switch.label())
            });
            let writes = listed_write_tools(&registry);
            let listed = registry.list();
            assert!(
                !listed.is_empty(),
                "{} / {}: tools/list must not be empty",
                server.name,
                switch.label()
            );

            if matches!(switch, SwitchValue::False) {
                if let Some(write_tool) = server.write_tool {
                    assert!(
                        writes.iter().any(|name| name == write_tool),
                        "{} / {}: write tool {write_tool} must be listed when writes are enabled, got {writes:?}",
                        server.name,
                        switch.label()
                    );
                    assert!(
                        registry.get(write_tool).is_some(),
                        "{} / {}: write tool {write_tool} must be callable when writes are enabled",
                        server.name,
                        switch.label()
                    );
                } else {
                    assert!(
                        writes.is_empty(),
                        "{} / {}: strictly read-only server listed write tools {writes:?}",
                        server.name,
                        switch.label()
                    );
                }
            } else {
                assert!(
                    writes.is_empty(),
                    "{} / {}: read-only mode listed write tools {writes:?}",
                    server.name,
                    switch.label()
                );
                assert!(
                    listed.iter().all(|def| def.annotations.read_only_hint),
                    "{} / {}: every listed tool must have read_only_hint",
                    server.name,
                    switch.label()
                );
                if let Some(write_tool) = server.write_tool {
                    assert!(
                        registry.get(write_tool).is_none(),
                        "{} / {}: write tool {write_tool} must not be listed or callable",
                        server.name,
                        switch.label()
                    );
                    let resp = registry
                        .dispatch(
                            server.name,
                            "0.1.0",
                            JsonRpcRequest {
                                jsonrpc: "2.0".to_string(),
                                id: Some(json!(1)),
                                method: "tools/call".to_string(),
                                params: Some(json!({
                                    "name": write_tool,
                                    "arguments": {}
                                })),
                            },
                        )
                        .await
                        .expect("tools/call must return a response");
                    let err = resp.error.unwrap_or_else(|| {
                        panic!(
                            "{} / {}: write tool {write_tool} must not be callable, got {:?}",
                            server.name,
                            switch.label(),
                            resp.result
                        )
                    });
                    assert_eq!(
                        err.code,
                        -32003,
                        "{} / {}: {}",
                        server.name,
                        switch.label(),
                        err.message
                    );
                }
            }
        }
    }
}

/// The Quick Start leaves writes off. The compose example gives every server the switch and
/// does not hide an old name from the program.
#[test]
fn the_examples_keep_the_switch_on_and_hand_over_the_old_names() {
    let readme = include_str!("../../../README.md");
    assert!(!readme.contains("\nexport MCP_READ_ONLY=\"false\""));

    let compose = include_str!("../../../docker-compose.example.yml");
    let servers = compose.matches("\n      MCP_READ_ONLY:").count();
    assert_eq!(servers, SERVERS.len());
    for old_name in ["HETZNER_READ_ONLY", "PROXMOX_READ_ONLY"] {
        assert!(
            compose.contains(&format!("\n      MCP_READ_ONLY:\n      {old_name}:")),
            "{old_name} and MCP_READ_ONLY must both reach the program, without a default"
        );
    }
}
