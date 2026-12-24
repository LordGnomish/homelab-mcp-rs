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

    use axum::extract::{Path, Request, State};
    use axum::http::StatusCode;
    use axum::middleware::{from_fn_with_state, Next};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use mcp_core::audit::AuditLogger;
    use mcp_core::protocol::ToolRegistry;
    use mcp_core::test_support::{
        assert_answers, assert_broken_answers, assert_health, checked, serve, BrokenUpstream,
        MarkedUpstream, R5_SECRET_MARKER as MARKER,
    };
    use serde_json::{json, Value};
    use tokio::sync::Mutex;

    use crate::SERVICE_NAME;
    use hetzner_mcp::client::{parse_protected_servers, HetznerClient};
    use hetzner_mcp::tools;

    const OPENAPI: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/openapi");

    #[derive(Default)]
    struct MockState {
        /// Every request, such as `GET /servers/101`.
        calls: Mutex<Vec<String>>,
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
                        202 => "Hel1",
                        300 => "",
                        500 => return Err(StatusCode::INTERNAL_SERVER_ERROR),
                        _ => "unknown",
                    };
                    let locked = id == 202;
                    Ok(Json(json!({ "server": {
                        "id": id,
                        "name": name,
                        "status": "running",
                        "protection": { "delete": locked, "rebuild": locked }
                    } })))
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
            .layer(from_fn_with_state(
                Arc::clone(&state),
                |State(st): State<Arc<MockState>>, req: Request, next: Next| async move {
                    let call = format!("{} {}", req.method(), req.uri().path());
                    st.calls.lock().await.push(call);
                    next.run(req).await
                },
            ))
            .with_state(Arc::clone(&state));
        (serve(checked(OPENAPI, app)).await, state)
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

    /// Without the `intent` lines, one table looks at them for all servers.
    fn read_audit_events(path: &PathBuf) -> Vec<Value> {
        let raw = std::fs::read_to_string(path).unwrap_or_default();
        raw.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str::<Value>(l).expect("valid audit json"))
            .filter(|event| event["phase"] != "intent")
            .collect()
    }

    #[tokio::test]
    async fn lists_20_tools_with_writes_on_and_14_in_read_only_mode() {
        let (base, _) = spawn_mock_hetzner().await;

        // Writes enabled (read_only = false): 14 RO + 6 write = 20 tools
        let client_rw = Arc::new(HetznerClient::new_for_test(
            base.clone(),
            "example-rw-token",
            false,
            &[],
            AuditLogger::new(SERVICE_NAME),
        ));
        let mut reg_rw = ToolRegistry::new();
        tools::register_all(&mut reg_rw, client_rw);
        assert_eq!(reg_rw.len(), 20);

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
        assert_eq!(write_count, 6);

        let prot_def = reg_rw.get("enable_server_protection").unwrap().definition();
        assert!(!prot_def.annotations.read_only_hint);
        assert!(!prot_def.annotations.destructive_hint);
        assert!(prot_def.annotations.idempotent_hint);

        let disable_def = reg_rw
            .get("disable_server_protection")
            .unwrap()
            .definition();
        assert!(!disable_def.annotations.read_only_hint);
        assert!(disable_def.annotations.destructive_hint);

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
        assert_eq!(events[3]["details"]["old"]["id"], 101);
        assert_eq!(events[3]["details"]["old"]["name"], "edge-01");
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
        assert_eq!(events[1]["details"]["new"]["server_type"], "cx22");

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
            events[0]["details"]["new"]["description"],
            "pre-upgrade-2026-12-22"
        );

        let _ = std::fs::remove_file(&audit_path);
    }

    #[test]
    fn protected_servers_parser_handles_whitespace_and_case() {
        let set = parse_protected_servers(" hel1 , , 12345 , Edge-Prod ").unwrap();
        assert!(set.contains("hel1"));
        assert!(set.contains("12345"));
        assert!(set.contains("edge-prod"));
        assert_eq!(set.len(), 3);
        for typo in [
            "hel1;edge-01",
            "hel1 edge-01",
            "\"hel1\"",
            "#202",
            "hel1\nedge-01",
        ] {
            assert!(parse_protected_servers(typo).is_err(), "{typo}");
        }
    }

    #[tokio::test]
    async fn switching_the_protection_is_absent_in_read_only_mode() {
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
        assert!(reg.get("enable_server_protection").is_none());
        assert!(reg.get("disable_server_protection").is_none());
        // Defense-in-depth: client rejects the POST even if called directly
        let body = json!({ "delete": true, "rebuild": true });
        assert!(client
            .post_json("/servers/202/actions/change_protection", Some(&body))
            .await
            .is_err());
        assert!(mock.protection_calls.lock().await.is_empty());
    }

    /// The tools with this list of protected servers.
    struct Bench {
        reg: ToolRegistry,
        mock: Arc<MockState>,
        audit_path: PathBuf,
    }

    impl Bench {
        async fn start(label: &str, list: &[&str]) -> Self {
            let (base, mock) = spawn_mock_hetzner().await;
            let audit_path = test_audit_path(label);
            let audit = AuditLogger::with_file(SERVICE_NAME, audit_path.clone());
            let client = HetznerClient::new_for_test(base, "example-rw-token", false, list, audit);
            let mut reg = ToolRegistry::new();
            tools::register_all(&mut reg, Arc::new(client));
            Self {
                reg,
                mock,
                audit_path,
            }
        }

        /// Returns the answer, what Hetzner was asked, and the new line in the log without `intent`.
        async fn call(
            &self,
            tool: &str,
            args: Value,
        ) -> (Result<Value, String>, Vec<String>, Value) {
            let answer = self.reg.get(tool).unwrap().call(args).await;
            let asked = std::mem::take(&mut *self.mock.calls.lock().await);
            let mut lines = read_audit_events(&self.audit_path);
            let _ = std::fs::remove_file(&self.audit_path);
            assert!(lines.len() < 2, "{tool}: more than one line");
            let line = lines.pop().unwrap_or_default();
            (answer.map_err(|e| e.to_string()), asked, line)
        }

        /// The call is refused after exactly these requests, and the log says why.
        async fn refuses(&self, tool: &str, args: Value, requests: &[&str], why: &str) -> Value {
            let (answer, asked, line) = self.call(tool, args).await;
            let error = answer.unwrap_err();
            assert!(error.contains(why), "{tool}: refused for another reason");
            assert_eq!(asked, requests, "{tool}");
            assert_eq!(line["outcome"], "blocked", "{tool}");
            assert!(line["details"]["reason"] == error, "{tool}: the reason");
            line["details"].clone()
        }
    }

    /// All changes that the guard looks at. The last three need the exact name.
    fn guarded_calls(id: u64, name: &str) -> [(&'static str, Value); 6] {
        let stop = |action| json!({ "server_id": id, "action": action });
        let named = json!({ "server_id": id, "confirm_server_name": name });
        let mut resize = named.clone();
        resize["server_type"] = json!("cx22");
        resize["upgrade_disk"] = json!(false);
        [
            ("power_action_server", stop("shutdown")),
            ("power_action_server", stop("reboot")),
            ("power_action_server", stop("poweroff")),
            ("disable_server_protection", named.clone()),
            ("delete_server", named),
            ("change_server_type", resize),
        ]
    }

    /// If the list has the id, nobody asks Hetzner. If it has the name, only the name is read.
    #[tokio::test]
    async fn a_listed_server_is_not_stopped_unlocked_or_deleted() {
        for (list, requests) in [("202", &[][..]), ("hel1", &["GET /servers/202"])] {
            let bench = Bench::start("listed", &[list]).await;
            let [guarded @ .., resize] = guarded_calls(202, "Hel1");
            for (tool, args) in guarded {
                let why = "HETZNER_PROTECTED_SERVERS";
                let line = bench.refuses(tool, args, requests, why).await;
                let names_it = line["server_name"] == "Hel1";
                assert_eq!(names_it, !requests.is_empty(), "{tool}");
            }
            // Everything else stays possible.
            let start = json!({ "server_id": 202, "action": "poweron" });
            let start = ("power_action_server", start);
            let lock = ("enable_server_protection", json!({ "server_id": 202 }));
            for (tool, args) in [resize, start, lock] {
                assert!(bench.call(tool, args).await.0.is_ok(), "{tool}");
            }
        }
    }

    #[tokio::test]
    async fn a_server_that_cannot_be_read_is_not_changed() {
        let bench = Bench::start("unread", &["hel1"]).await;
        for (id, request) in [(300, "GET /servers/300"), (500, "GET /servers/500")] {
            for (tool, args) in guarded_calls(id, "edge-01") {
                bench
                    .refuses(tool, args, &[request], "upstream HTTP 50")
                    .await;
            }
        }
    }

    #[tokio::test]
    async fn only_the_exact_name_is_a_confirm() {
        let bench = Bench::start("confirm", &[]).await;
        for (tool, args) in guarded_calls(101, "Edge-01").into_iter().skip(3) {
            let why = "does not match";
            let line = bench.refuses(tool, args, &["GET /servers/101"], why).await;
            assert_eq!(line["server_name"], "edge-01", "{tool}");
            assert_eq!(line["confirm_server_name"], "Edge-01", "{tool}");
        }
        // Without a name nobody asks Hetzner.
        for (tool, mut args) in guarded_calls(101, "  ").into_iter().skip(3) {
            for _ in 0..2 {
                let (answer, asked, _) = bench.call(tool, args.clone()).await;
                assert!(answer.is_err() && asked.is_empty(), "{tool}");
                args.as_object_mut().unwrap().remove("confirm_server_name");
            }
        }
    }

    /// A list does not get in the way of the other servers.
    #[tokio::test]
    async fn a_server_that_is_not_listed_is_changed() {
        let bench = Bench::start("not-listed", &["hel1"]).await;
        let on = ("enable_server_protection", json!({ "server_id": 101 }));
        for (tool, args) in guarded_calls(101, "edge-01").into_iter().chain([on]) {
            let (answer, asked, line) = bench.call(tool, args).await;
            assert!(answer.is_ok(), "{tool}");
            assert_eq!(asked.len(), 2, "{tool}: one look and one change");
            assert_eq!(line["outcome"], "ok", "{tool}");
            let names_it = line["details"].to_string().contains("edge-01");
            assert_eq!(names_it, tool != "power_action_server", "{tool}");
        }
        let locks = |on| (101, json!({ "delete": on, "rebuild": on }));
        let sent = bench.mock.protection_calls.lock().await;
        assert_eq!(*sent, [locks(false), locks(true)]);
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

    fn marked_answer(path: &str) -> Value {
        let location =
            json!({ "id": 9, "name": "fsn1", "city": "Falkenstein", "network_zone": "eu-central" });
        let price =
            json!([{ "location": "fsn1", "price_monthly": { "net": "3.29", "gross": "3.92" } }]);
        let labels = json!({ "env": "prod", "key": "rotation" });
        let server = json!({
            "id": 101, "name": "edge-01", "status": "running", "rescue_enabled": true, "volumes": [3],
            "public_net": {
                "ipv4": { "ip": "192.0.2.11", "dns_ptr": "edge.example.com" },
                "ipv6": { "ip": "2001:db8::/64", "dns_ptr": [{ "ip": "2001:db8::1", "dns_ptr": "six.example.com" }] },
                "floating_ips": [4], "firewalls": [{ "id": 1, "status": "applied" }]
            },
            "private_net": [{ "network": 2, "ip": "192.0.2.130" }],
            "server_type": { "name": "cx22", "cores": 2 }, "location": location, "iso": null,
            "image": { "id": 6, "name": "ubuntu" }, "protection": { "delete": true }, "labels": labels
        });
        let firewall = json!({
            "id": 1, "name": "edge-fw", "labels": labels,
            "rules": [{ "direction": "in", "protocol": "tcp", "port": "443", "source_ips": ["192.0.2.0/24"] }],
            "applied_to": [{ "type": "label_selector", "label_selector": { "selector": "env=prod" } }]
        });
        let ip = |id: i64| {
            json!({
                "id": id, "ip": "192.0.2.10", "dns_ptr": [{ "ip": "192.0.2.10", "dns_ptr": "a.example.com" }],
                "protection": { "delete": true }, "labels": labels
            })
        };
        let name = match path {
            "/servers/actions" => "actions",
            _ => path.trim_start_matches('/').split('/').next().unwrap(),
        };
        let entry = match name {
            "servers" => server.clone(),
            "firewalls" => firewall.clone(),
            "networks" => json!({
                "id": 2, "name": "lab-net", "subnets": [{ "type": "cloud", "ip_range": "192.0.2.128/25" }],
                "routes": [{ "destination": "192.0.2.0/25", "gateway": "192.0.2.129" }]
            }),
            "volumes" => json!({ "id": 3, "name": "data", "server": 101, "location": location }),
            "floating_ips" => {
                let mut ip = ip(4);
                ip["description"] = json!("mail");
                ip["server"] = json!(101);
                ip["home_location"] = location.clone();
                ip
            }
            "primary_ips" => {
                let mut ip = ip(5);
                ip["assignee_id"] = json!(101);
                ip["location"] = location.clone();
                ip
            }
            "images" => {
                json!({ "id": 6, "type": "snapshot", "created_from": { "id": 101, "name": "edge-01" } })
            }
            "ssh_keys" => {
                json!({ "id": 7, "name": "laptop", "fingerprint": "aa:bb", "public_key": MARKER })
            }
            "actions" => json!({
                "id": 8, "command": "start_server", "status": "error", "resources": [{ "id": 101, "type": "server" }],
                "error": { "code": "action_failed", "message": "Action failed" }
            }),
            "locations" => location.clone(),
            "pricing" => json!({}),
            _ => panic!("no answer for {path}"),
        };
        match path {
            "/servers/101" => json!({ "server": server }),
            "/firewalls/1" => json!({ "firewall": firewall }),
            "/servers/101/metrics" => json!({ "metrics": {
                "step": 60, "time_series": { "network.0.bandwidth.in": { "values": [[1766300000.5, "42"]] } }
            } }),
            "/pricing" => json!({ "pricing": {
                "currency": "EUR", "server_types": [{ "id": 1, "name": "cx22", "prices": price }],
                "primary_ips": [{ "type": "ipv4", "prices": price }],
                "floating_ips": [{ "type": "ipv4", "prices": price }],
                "volume": { "price_per_gb_month": { "net": "0.044" } }
            } }),
            _ => {
                json!({ name: [entry], "meta": { "pagination": { "page": 1, "next_page": 2, "last_page": 2 } } })
            }
        }
    }

    #[tokio::test]
    async fn read_tools_show_their_fields_and_no_secret() {
        const WHOLE: &[&str] = &["rules", "applied_to", "labels"];
        let more = json!({
            "name": "lab", "label_selector": "a=b", "ip": "192.0.2.10", "fingerprint": "aa:bb",
            "sort": "id:asc"
        });
        let upstream = MarkedUpstream::spawn_checked(marked_answer, WHOLE, OPENAPI, more).await;
        let client = Arc::new(HetznerClient::new_for_test(
            upstream.base.clone(),
            "example-ro-token",
            false,
            &[],
            AuditLogger::new(SERVICE_NAME),
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        assert_answers(
            &reg,
            &upstream,
            &[
                ("list_servers", json!({}), Some("")),
                ("list_servers", json!({ "status": "running" }), Some("")),
                ("get_server", json!({ "server_id": 101 }), Some("")),
                (
                    "get_server_metrics",
                    json!({
                        "server_id": 101, "metric_type": "cpu",
                        "start": "2026-12-24T00:00:00Z", "end": "2026-12-24T01:00:00Z"
                    }),
                    Some(""),
                ),
                ("list_firewalls", json!({}), Some("")),
                ("get_firewall", json!({ "firewall_id": 1 }), Some("")),
                ("list_networks", json!({}), Some("")),
                ("list_volumes", json!({}), Some("")),
                ("list_volumes", json!({ "status": "available" }), Some("")),
                ("list_floating_ips", json!({}), Some("")),
                ("list_primary_ips", json!({}), Some("")),
                ("list_images", json!({}), Some("")),
                ("list_images", json!({ "status": "available" }), Some("")),
                ("list_ssh_keys", json!({}), Some("")),
                ("list_actions", json!({}), Some("")),
                ("list_locations", json!({}), Some("")),
                ("get_pricing", json!({}), Some("")),
            ],
        )
        .await;
    }

    #[tokio::test]
    async fn a_broken_answer_is_an_error_and_no_write_follows() {
        let upstream = BrokenUpstream::spawn().await;
        let client = Arc::new(HetznerClient::new_for_test(
            upstream.base.clone(),
            "example-rw-token",
            false,
            &[],
            AuditLogger::new(SERVICE_NAME),
        ));
        assert_health(&*client, &upstream, &[""]).await;
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        assert_broken_answers(&reg, &upstream, &[]).await;
    }
}
