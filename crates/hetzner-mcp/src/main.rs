use std::sync::Arc;

use mcp_core::protocol::ToolRegistry;
use mcp_core::server::run_service;

use hetzner_mcp::client;
use hetzner_mcp::tools;

const SERVICE_NAME: &str = "hetzner-mcp";
const DEFAULT_PORT: u16 = 8766;

#[tokio::main]
async fn main() {
    run_service(
        SERVICE_NAME,
        env!("CARGO_PKG_VERSION"),
        DEFAULT_PORT,
        || {
            let client = Arc::new(client::HetznerClient::from_env()?);
            let mut registry = ToolRegistry::new();
            tools::register_all(&mut registry, Arc::clone(&client));
            Ok::<_, mcp_core::error::McpError>((registry, client))
        },
    )
    .await;
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use axum::extract::{Path, State};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use mcp_core::audit::AuditLogger;
    use mcp_core::protocol::ToolRegistry;
    use serde_json::{json, Value};
    use tokio::sync::Mutex;

    use crate::SERVICE_NAME;
    use hetzner_mcp::client::{parse_protected_servers, HetznerClient};
    use hetzner_mcp::tools;

    #[derive(Default)]
    struct MockState {
        delete_calls: AtomicUsize,
        power_calls: Mutex<Vec<(u64, String)>>,
        change_type_calls: Mutex<Vec<(u64, Value)>>,
        snapshot_calls: Mutex<Vec<(u64, Value)>>,
        protection_calls: Mutex<Vec<(u64, Value)>>,
    }

    async fn spawn_mock_hetzner() -> (String, Arc<MockState>) {
        let state = Arc::new(MockState::default());

        let app = Router::new()
            .route(
                "/servers",
                get(|| async {
                    Json(json!({
                        "servers": [
                            { "id": 101, "name": "edge-01", "status": "running" },
                            { "id": 202, "name": "hel1", "status": "running" }
                        ]
                    }))
                }),
            )
            .route(
                "/servers/{id}",
                get(|Path(id): Path<u64>| async move {
                    let name = match id {
                        101 => "edge-01",
                        202 => "hel1",
                        _ => "unknown",
                    };
                    Json(json!({ "server": { "id": id, "name": name } }))
                })
                .delete(|State(st): State<Arc<MockState>>, Path(id): Path<u64>| async move {
                    st.delete_calls.fetch_add(1, Ordering::SeqCst);
                    Json(json!({
                        "action": { "id": 9001, "command": "delete_server", "status": "running", "server_id": id }
                    }))
                }),
            )
            .route(
                "/servers/{id}/actions/change_type",
                post(
                    |State(st): State<Arc<MockState>>, Path(id): Path<u64>, Json(body): Json<Value>| async move {
                        st.change_type_calls.lock().await.push((id, body));
                        Json(json!({
                            "action": { "id": 9002, "command": "change_server_type", "status": "running" }
                        }))
                    },
                ),
            )
            .route(
                "/servers/{id}/actions/change_protection",
                post(
                    |State(st): State<Arc<MockState>>, Path(id): Path<u64>, Json(body): Json<Value>| async move {
                        st.protection_calls.lock().await.push((id, body));
                        Json(json!({
                            "action": { "id": 9004, "command": "change_protection", "status": "running" }
                        }))
                    },
                ),
            )
            .route(
                "/servers/{id}/actions/create_image",
                post(
                    |State(st): State<Arc<MockState>>, Path(id): Path<u64>, Json(body): Json<Value>| async move {
                        st.snapshot_calls.lock().await.push((id, body));
                        Json(json!({
                            "image": { "id": 7001, "type": "snapshot" },
                            "action": { "id": 9003, "command": "create_image", "status": "running" }
                        }))
                    },
                ),
            )
            .route(
                "/servers/{id}/actions/{action}",
                post(
                    |State(st): State<Arc<MockState>>, Path((id, action)): Path<(u64, String)>| async move {
                        st.power_calls.lock().await.push((id, action.clone()));
                        Json(json!({
                            "action": { "id": 9004, "command": action, "status": "running" }
                        }))
                    },
                ),
            )
            .route(
                "/pricing",
                get(|| async { Json(json!({ "pricing": { "currency": "EUR" } })) }),
            )
            .with_state(Arc::clone(&state));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}"), state)
    }

    fn test_audit_path(label: &str) -> PathBuf {
        // Private, per-crate directory under the build tree (never the shared system temp dir).
        let audit_dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-audit");
        std::fs::create_dir_all(&audit_dir).unwrap();
        let path = audit_dir.join(format!("hetzner-mcp-{label}-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path
    }

    fn read_audit_events(path: &PathBuf) -> Vec<Value> {
        let raw = std::fs::read_to_string(path).unwrap_or_default();
        raw.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str::<Value>(l).expect("valid audit json"))
            .collect()
    }

    #[tokio::test]
    async fn lists_19_tools_with_writes_on_and_14_in_read_only_mode() {
        let (base, _) = spawn_mock_hetzner().await;

        // Writes enabled (read_only = false): 14 RO + 5 write = 19 tools
        let client_rw = Arc::new(HetznerClient::new_for_test(
            base.clone(),
            "example-rw-token",
            false,
            &[],
            AuditLogger::new(SERVICE_NAME),
        ));
        let mut reg_rw = ToolRegistry::new();
        tools::register_all(&mut reg_rw, client_rw);
        assert_eq!(reg_rw.len(), 19);

        let ro_count = reg_rw
            .list()
            .iter()
            .filter(|d| d.annotations.read_only_hint)
            .count();
        let write_count = reg_rw
            .list()
            .iter()
            .filter(|d| !d.annotations.read_only_hint)
            .count();
        assert_eq!(ro_count, 14);
        assert_eq!(write_count, 5);

        let prot_def = reg_rw.get("change_server_protection").unwrap().definition();
        assert!(!prot_def.annotations.read_only_hint);
        assert!(!prot_def.annotations.destructive_hint);
        assert!(prot_def.annotations.idempotent_hint);

        let del_def = reg_rw.get("delete_server").unwrap().definition();
        assert!(!del_def.annotations.read_only_hint);
        assert!(del_def.annotations.destructive_hint);
        assert!(!del_def.annotations.idempotent_hint);

        let pwr_def = reg_rw.get("power_action_server").unwrap().definition();
        assert!(!pwr_def.annotations.read_only_hint);
        assert!(pwr_def.annotations.destructive_hint);

        let chg_def = reg_rw.get("change_server_type").unwrap().definition();
        assert!(!chg_def.annotations.read_only_hint);
        assert!(!chg_def.annotations.destructive_hint);

        let snap_def = reg_rw.get("create_server_snapshot").unwrap().definition();
        assert!(!snap_def.annotations.read_only_hint);
        assert!(!snap_def.annotations.destructive_hint);

        // Read-only mode: only 14 GET-only tools
        let client_ro = Arc::new(HetznerClient::new_for_test(
            base,
            "example-ro-token",
            true,
            &[],
            AuditLogger::new(SERVICE_NAME),
        ));
        let mut reg_ro = ToolRegistry::new();
        tools::register_all(&mut reg_ro, Arc::clone(&client_ro));
        reg_ro.set_read_only(true);
        assert_eq!(reg_ro.len(), 14);
        for def in reg_ro.list() {
            assert!(def.annotations.read_only_hint);
            assert!(!def.annotations.destructive_hint);
        }
        // Defense-in-depth: client itself rejects mutating HTTP calls in read-only mode
        assert!(client_ro.delete("/servers/101").await.is_err());
        assert!(client_ro
            .post_json("/servers/101/actions/reboot", None)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn read_only_tools_still_work_and_validate() {
        let (base, _) = spawn_mock_hetzner().await;
        let client = Arc::new(HetznerClient::new_for_test(
            base,
            "example-ro-token",
            false,
            &[],
            AuditLogger::new(SERVICE_NAME),
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        let servers = reg
            .get("list_servers")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert_eq!(servers["servers"][0]["name"], "edge-01");

        let detail = reg
            .get("get_server")
            .unwrap()
            .call(json!({ "server_id": 101 }))
            .await
            .unwrap();
        assert_eq!(detail["server"]["id"], 101);

        assert!(reg
            .get("get_server")
            .unwrap()
            .call(json!({ "server_id": -1 }))
            .await
            .is_err());

        assert!(reg
            .get("list_actions")
            .unwrap()
            .call(json!({ "sort": "DROP TABLE" }))
            .await
            .is_err());

        let pricing = reg
            .get("get_pricing")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert_eq!(pricing["pricing"]["currency"], "EUR");
    }

    #[tokio::test]
    async fn delete_server_guards_and_audit_log() {
        let (base, mock) = spawn_mock_hetzner().await;
        let audit_path = test_audit_path("delete");
        let audit = AuditLogger::with_file(SERVICE_NAME, audit_path.clone());
        let client = Arc::new(HetznerClient::new_for_test(
            base,
            "example-rw-token",
            false,
            &["hel1", "999"],
            audit,
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        let tool = reg.get("delete_server").unwrap();

        // 1. Name mismatch (case-sensitive) rejected before DELETE
        let err = tool
            .call(json!({ "server_id": 101, "confirm_server_name": "Edge-01" }))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("does not match"));
        assert_eq!(mock.delete_calls.load(Ordering::SeqCst), 0);

        // 2. Protected server rejected even with exact confirm_server_name
        let err = tool
            .call(json!({ "server_id": 202, "confirm_server_name": "hel1" }))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("HETZNER_PROTECTED_SERVERS"));
        assert_eq!(mock.delete_calls.load(Ordering::SeqCst), 0);

        // 3. Protected server by numeric ID rejected
        let err = tool
            .call(json!({ "server_id": 999, "confirm_server_name": "unknown" }))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("HETZNER_PROTECTED_SERVERS"));
        assert_eq!(mock.delete_calls.load(Ordering::SeqCst), 0);

        // 4. Invalid server_id / empty confirm_server_name rejected
        assert!(tool
            .call(json!({ "server_id": 0, "confirm_server_name": "edge-01" }))
            .await
            .is_err());
        assert!(tool
            .call(json!({ "server_id": 101, "confirm_server_name": "   " }))
            .await
            .is_err());

        // 5. Valid delete succeeds and emits structured JSON audit event
        let resp = tool
            .call(json!({ "server_id": 101, "confirm_server_name": "edge-01" }))
            .await
            .unwrap();
        assert_eq!(resp["action"]["id"], 9001);
        assert_eq!(mock.delete_calls.load(Ordering::SeqCst), 1);

        let events = read_audit_events(&audit_path);
        assert_eq!(events.len(), 4);
        assert_eq!(events[0]["outcome"], "blocked");
        assert_eq!(events[1]["outcome"], "blocked");
        assert_eq!(events[2]["outcome"], "blocked");
        assert_eq!(events[3]["tool"], "delete_server");
        assert_eq!(events[3]["action"], "delete_server");
        assert_eq!(events[3]["outcome"], "ok");
        assert_eq!(events[3]["details"]["server_id"], 101);
        assert_eq!(events[3]["details"]["server_name"], "edge-01");
        assert!(events[3]["timestamp"].as_str().unwrap().ends_with('Z'));

        let _ = std::fs::remove_file(&audit_path);
    }

    #[tokio::test]
    async fn power_action_server_validates_enum_and_audits() {
        let (base, mock) = spawn_mock_hetzner().await;
        let audit_path = test_audit_path("power");
        let audit = AuditLogger::with_file(SERVICE_NAME, audit_path.clone());
        let client = Arc::new(HetznerClient::new_for_test(
            base,
            "example-rw-token",
            false,
            &[],
            audit,
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        let tool = reg.get("power_action_server").unwrap();

        // Invalid enum values rejected
        assert!(tool
            .call(json!({ "server_id": 101, "action": "reset" }))
            .await
            .is_err());
        assert!(tool
            .call(json!({ "server_id": 101, "action": "../delete" }))
            .await
            .is_err());
        assert!(tool
            .call(json!({ "server_id": 0, "action": "reboot" }))
            .await
            .is_err());
        assert!(mock.power_calls.lock().await.is_empty());

        // Valid actions succeed
        for act in ["poweron", "shutdown", "reboot", "poweroff"] {
            let resp = tool
                .call(json!({ "server_id": 101, "action": act }))
                .await
                .unwrap();
            assert_eq!(resp["action"]["command"], act);
        }

        assert_eq!(mock.power_calls.lock().await.len(), 4);
        let events = read_audit_events(&audit_path);
        assert_eq!(events.len(), 4);
        assert_eq!(events[2]["tool"], "power_action_server");
        assert_eq!(events[2]["action"], "reboot");
        assert_eq!(events[2]["outcome"], "ok");

        let _ = std::fs::remove_file(&audit_path);
    }

    #[tokio::test]
    async fn change_server_type_validates_and_audits() {
        let (base, mock) = spawn_mock_hetzner().await;
        let audit_path = test_audit_path("change-type");
        let audit = AuditLogger::with_file(SERVICE_NAME, audit_path.clone());
        let client = Arc::new(HetznerClient::new_for_test(
            base,
            "example-rw-token",
            false,
            &[],
            audit,
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        let tool = reg.get("change_server_type").unwrap();

        // Invalid server_type format rejected
        assert!(tool
            .call(json!({
                "server_id": 101,
                "server_type": "CX22",
                "upgrade_disk": false,
                "confirm_server_name": "edge-01"
            }))
            .await
            .is_err());
        assert!(tool
            .call(json!({
                "server_id": 101,
                "server_type": "cx22;rm",
                "upgrade_disk": false,
                "confirm_server_name": "edge-01"
            }))
            .await
            .is_err());

        // Name mismatch rejected
        assert!(tool
            .call(json!({
                "server_id": 101,
                "server_type": "cx22",
                "upgrade_disk": false,
                "confirm_server_name": "wrong-name"
            }))
            .await
            .is_err());
        assert!(mock.change_type_calls.lock().await.is_empty());

        // Valid resize succeeds
        let resp = tool
            .call(json!({
                "server_id": 101,
                "server_type": "cx22",
                "upgrade_disk": false,
                "confirm_server_name": "edge-01"
            }))
            .await
            .unwrap();
        assert_eq!(resp["action"]["id"], 9002);

        let calls = mock.change_type_calls.lock().await;
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, 101);
        assert_eq!(calls[0].1["server_type"], "cx22");
        assert_eq!(calls[0].1["upgrade_disk"], false);

        let events = read_audit_events(&audit_path);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["outcome"], "blocked");
        assert_eq!(events[1]["tool"], "change_server_type");
        assert_eq!(events[1]["outcome"], "ok");
        assert_eq!(events[1]["details"]["server_type"], "cx22");

        let _ = std::fs::remove_file(&audit_path);
    }

    #[tokio::test]
    async fn create_server_snapshot_validates_and_audits() {
        let (base, mock) = spawn_mock_hetzner().await;
        let audit_path = test_audit_path("snapshot");
        let audit = AuditLogger::with_file(SERVICE_NAME, audit_path.clone());
        let client = Arc::new(HetznerClient::new_for_test(
            base,
            "example-rw-token",
            false,
            &[],
            audit,
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        let tool = reg.get("create_server_snapshot").unwrap();

        // Empty description rejected
        assert!(tool
            .call(json!({ "server_id": 101, "description": "   " }))
            .await
            .is_err());

        // Too-long description (> 200 chars) rejected
        let long_desc = "a".repeat(201);
        assert!(tool
            .call(json!({ "server_id": 101, "description": long_desc }))
            .await
            .is_err());

        // Control chars rejected
        assert!(tool
            .call(json!({ "server_id": 101, "description": "snap\n1" }))
            .await
            .is_err());
        assert!(mock.snapshot_calls.lock().await.is_empty());

        // Valid snapshot succeeds
        let resp = tool
            .call(json!({ "server_id": 101, "description": "pre-upgrade-2026-12-22" }))
            .await
            .unwrap();
        assert_eq!(resp["image"]["id"], 7001);

        let calls = mock.snapshot_calls.lock().await;
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, 101);
        assert_eq!(calls[0].1["type"], "snapshot");
        assert_eq!(calls[0].1["description"], "pre-upgrade-2026-12-22");

        let events = read_audit_events(&audit_path);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["tool"], "create_server_snapshot");
        assert_eq!(events[0]["outcome"], "ok");
        assert_eq!(
            events[0]["details"]["description"],
            "pre-upgrade-2026-12-22"
        );

        let _ = std::fs::remove_file(&audit_path);
    }

    #[test]
    fn protected_servers_parser_handles_whitespace_and_case() {
        let set = parse_protected_servers(" hel1 , , 12345 , Edge-Prod ");
        assert!(set.contains("hel1"));
        assert!(set.contains("12345"));
        assert!(set.contains("edge-prod"));
        assert_eq!(set.len(), 3);
    }

    #[tokio::test]
    async fn change_server_protection_validates_guards_and_audits() {
        let (base, mock) = spawn_mock_hetzner().await;
        let audit_path = test_audit_path("protection");
        let audit = AuditLogger::with_file(SERVICE_NAME, audit_path.clone());
        let client = Arc::new(HetznerClient::new_for_test(
            base,
            "example-rw-token",
            false,
            &["hel1"],
            audit,
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        let tool = reg.get("change_server_protection").unwrap();

        // Input validation: server_id, missing/non-bool flags
        for bad in [
            json!({ "server_id": 0, "delete": true, "rebuild": true }),
            json!({ "server_id": -5, "delete": true, "rebuild": true }),
            json!({ "server_id": "101", "delete": true, "rebuild": true }),
            json!({ "delete": true, "rebuild": true }),
            json!({ "server_id": 101, "rebuild": true }),
            json!({ "server_id": 101, "delete": true }),
            json!({ "server_id": 101, "delete": "true", "rebuild": true }),
            json!({ "server_id": 101, "delete": true, "rebuild": 1 }),
        ] {
            assert!(tool.call(bad).await.is_err());
        }

        // Mismatched flags rejected (Hetzner requires delete == rebuild)
        assert!(tool
            .call(json!({ "server_id": 101, "delete": true, "rebuild": false }))
            .await
            .is_err());
        assert!(tool
            .call(json!({ "server_id": 101, "delete": false, "rebuild": true }))
            .await
            .is_err());
        assert!(mock.protection_calls.lock().await.is_empty());

        // Protected server: disabling refused, enabling allowed
        let err = tool
            .call(json!({ "server_id": 202, "delete": false, "rebuild": false }))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("HETZNER_PROTECTED_SERVERS"));
        assert!(mock.protection_calls.lock().await.is_empty());

        let resp = tool
            .call(json!({ "server_id": 202, "delete": true, "rebuild": true }))
            .await
            .unwrap();
        assert_eq!(resp["action"]["id"], 9004);

        // Unprotected server: disabling allowed
        tool.call(json!({ "server_id": 101, "delete": false, "rebuild": false }))
            .await
            .unwrap();

        {
            let calls = mock.protection_calls.lock().await;
            assert_eq!(calls.len(), 2);
            assert_eq!(calls[0].0, 202);
            assert_eq!(calls[0].1, json!({ "delete": true, "rebuild": true }));
            assert_eq!(calls[1].0, 101);
            assert_eq!(calls[1].1, json!({ "delete": false, "rebuild": false }));
        }

        let events = read_audit_events(&audit_path);
        assert_eq!(events.len(), 3);
        assert_eq!(events[0]["tool"], "change_server_protection");
        assert_eq!(events[0]["outcome"], "blocked");
        assert_eq!(events[1]["outcome"], "ok");
        assert_eq!(events[1]["details"]["server_name"], "hel1");
        assert_eq!(events[1]["details"]["delete"], true);
        assert_eq!(events[2]["outcome"], "ok");
        assert_eq!(events[2]["details"]["rebuild"], false);

        let _ = std::fs::remove_file(&audit_path);
    }

    #[tokio::test]
    async fn change_server_protection_absent_in_read_only_mode() {
        let (base, mock) = spawn_mock_hetzner().await;
        let client = Arc::new(HetznerClient::new_for_test(
            base,
            "example-ro-token",
            true,
            &[],
            AuditLogger::new(SERVICE_NAME),
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, Arc::clone(&client));
        reg.set_read_only(true);
        assert!(reg.get("change_server_protection").is_none());
        // Defense-in-depth: client rejects the POST even if called directly
        let body = json!({ "delete": true, "rebuild": true });
        assert!(client
            .post_json("/servers/202/actions/change_protection", Some(&body))
            .await
            .is_err());
        assert!(mock.protection_calls.lock().await.is_empty());
    }

    #[tokio::test]
    async fn all_tools_reject_unknown_field_with_zero_upstream_calls() {
        let (base, _port, hits) = mcp_core::test_support::spawn_counting_tcp_upstream().await;
        let client = Arc::new(HetznerClient::new_for_test(
            base,
            "example-rw-token",
            false,
            &[],
            AuditLogger::new(crate::SERVICE_NAME),
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        mcp_core::test_support::assert_all_tools_enforce_schema(crate::SERVICE_NAME, &reg, &hits)
            .await;
    }

    async fn spawn_secret_mock_hetzner() -> String {
        let app = Router::new().fallback(get(|| async {
            let mut body = json!({
                "servers": [{ "id": 101, "name": "edge-01", "status": "running" }],
                "server": { "id": 101, "name": "edge-01", "status": "running" },
                "metrics": { "start": "2026-12-21T00:00:00Z", "end": "2026-12-21T01:00:00Z", "step": 60, "time_series": {} },
                "firewalls": [{ "id": 1, "name": "edge-fw" }],
                "firewall": { "id": 1, "name": "edge-fw" },
                "networks": [{ "id": 2, "name": "lab-net" }],
                "volumes": [{ "id": 3, "name": "data" }],
                "floating_ips": [{ "id": 4, "name": "edge-ip", "ip": "192.0.2.10" }],
                "primary_ips": [{ "id": 5, "name": "edge-primary", "ip": "192.0.2.11" }],
                "images": [{ "id": 6, "name": "ubuntu", "type": "system" }],
                "ssh_keys": [{ "id": 7, "name": "laptop", "fingerprint": "aa:bb" }],
                "actions": [{ "id": 8, "command": "start_server", "status": "success" }],
                "locations": [{ "id": 9, "name": "fsn1", "city": "Falkenstein" }],
                "pricing": { "currency": "EUR" },
                "meta": { "pagination": { "page": 1 } }
            });
            mcp_core::test_support::inject_r5_secret_fields(&mut body);
            Json(body)
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn read_tools_keep_upstream_secrets_out_of_answers() {
        let base = spawn_secret_mock_hetzner().await;
        let client = Arc::new(HetznerClient::new_for_test(
            base,
            "example-ro-token",
            false,
            &[],
            AuditLogger::new(SERVICE_NAME),
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        mcp_core::test_support::assert_read_tools_hide_secret_marker(
            &reg,
            &[
                ("list_servers", json!({})),
                ("get_server", json!({ "server_id": 101 })),
                (
                    "get_server_metrics",
                    json!({ "server_id": 101, "metric_type": "cpu" }),
                ),
                ("list_firewalls", json!({})),
                ("get_firewall", json!({ "firewall_id": 1 })),
                ("list_networks", json!({})),
                ("list_volumes", json!({})),
                ("list_floating_ips", json!({})),
                ("list_primary_ips", json!({})),
                ("list_images", json!({})),
                ("list_ssh_keys", json!({})),
                ("list_actions", json!({})),
                ("list_locations", json!({})),
                ("get_pricing", json!({})),
            ],
        )
        .await;
    }
}
