use std::sync::Arc;

use mcp_core::protocol::ToolRegistry;
use mcp_core::server::run_service;

use adguard_mcp::client;
use adguard_mcp::tools;

const SERVICE_NAME: &str = "adguard-mcp";
const DEFAULT_PORT: u16 = 8771;

#[tokio::main]
async fn main() {
    run_service(
        SERVICE_NAME,
        env!("CARGO_PKG_VERSION"),
        DEFAULT_PORT,
        || {
            let client = Arc::new(client::AdGuardClient::from_env()?);
            let mut registry = ToolRegistry::new();
            tools::register_all(&mut registry, Arc::clone(&client));
            Ok::<_, mcp_core::error::McpError>((registry, client))
        },
    )
    .await;
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::http::{StatusCode, Uri};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use mcp_core::protocol::{JsonRpcRequest, ToolRegistry};
    use mcp_core::test_support::{
        assert_answers, assert_broken_answers, assert_health, checked, serve, BrokenUpstream,
        MarkedUpstream, R5_SECRET_MARKER as MARKER,
    };
    use serde_json::{json, Value};

    use adguard_mcp::client::AdGuardClient;
    use adguard_mcp::tools::{self, validate_rewrite_answer, validate_rewrite_domain};

    const OPENAPI: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/openapi");

    async fn spawn_mock_adguard() -> String {
        let app = Router::new()
            .route(
                "/control/status",
                get(|| async {
                    Json(json!({ "version": "v0.107.55", "protection_enabled": true }))
                }),
            )
            .route(
                "/control/stats",
                get(|| async {
                    Json(json!({ "num_dns_queries": 1000, "num_blocked_filtering": 250 }))
                }),
            )
            .route(
                "/control/querylog",
                get(|| async {
                    Json(json!({ "data": [{ "question": { "name": "example.com" } }] }))
                }),
            )
            .route(
                "/control/filtering/status",
                get(|| async {
                    Json(json!({ "enabled": true, "interval": 72, "user_rules": ["||tracker.example^"] }))
                }),
            )
            .route(
                "/control/filtering/config",
                post(|Json(b): Json<Value>| async move { Json(json!({ "ok": true, "body": b })) }),
            )
            .route(
                "/control/blocked_services/get",
                get(|| async { Json(json!({ "ids": ["tiktok"] })) }),
            )
            .route(
                "/control/rewrite/list",
                get(|| async {
                    Json(json!([{ "domain": "app.example.com", "answer": "192.0.2.10" }]))
                }),
            )
            .route(
                "/control/rewrite/add",
                post(|Json(_b): Json<Value>| async { Json(json!({ "ok": true })) }),
            )
            .route(
                "/control/rewrite/delete",
                post(|Json(_b): Json<Value>| async { Json(json!({ "ok": true })) }),
            )
            .route(
                "/control/protection",
                post(|Json(b): Json<Value>| async move { Json(json!({ "ok": true, "body": b })) }),
            )
            .route(
                "/control/filtering/set_rules",
                post(|Json(_b): Json<Value>| async { Json(json!({ "ok": true })) }),
            );
        serve(checked(OPENAPI, app)).await
    }

    async fn spawn_error_adguard() -> String {
        let app = Router::new().route(
            "/control/status",
            get(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "upstream failure") }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[test]
    fn validates_rewrite_domains_and_answers() {
        assert!(validate_rewrite_domain("app.example.com").is_ok());
        assert!(validate_rewrite_domain("*.example.com").is_ok());
        assert!(validate_rewrite_domain("bad domain!").is_err());
        assert!(validate_rewrite_domain("").is_err());
        assert!(validate_rewrite_answer("192.0.2.10").is_ok());
        assert!(validate_rewrite_answer("2001:db8::1").is_ok());
        assert!(validate_rewrite_answer("target.example.com").is_ok());
        assert!(validate_rewrite_answer("http://evil.example").is_err());
    }

    #[tokio::test]
    async fn registers_all_11_tools_and_executes_read_tools() {
        let base = spawn_mock_adguard().await;
        let client = Arc::new(AdGuardClient::new_for_test(base));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        assert_eq!(reg.len(), 11);
        let ro_count = reg
            .list()
            .iter()
            .filter(|d| d.annotations.read_only_hint)
            .count();
        assert_eq!(ro_count, 6);

        let st = reg
            .get("get_status")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert_eq!(st["protection_enabled"], true);

        let stats = reg.get("get_stats").unwrap().call(json!({})).await.unwrap();
        assert_eq!(stats["num_dns_queries"], 1000);

        let qlog = reg
            .get("get_query_log")
            .unwrap()
            .call(json!({ "limit": 10 }))
            .await
            .unwrap();
        assert_eq!(qlog["data"][0]["question"]["name"], "example.com");

        let rewrites = reg
            .get("list_rewrites")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert_eq!(rewrites[0]["domain"], "app.example.com");
    }

    #[tokio::test]
    async fn write_tools_validate_inputs_and_execute_mutations() {
        let base = spawn_mock_adguard().await;
        let client = Arc::new(AdGuardClient::new_for_test(base));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        let add = reg
            .get("add_rewrite")
            .unwrap()
            .call(json!({ "domain": "nas.example.com", "answer": "192.0.2.50" }))
            .await
            .unwrap();
        assert_eq!(add["ok"], true);

        let del = reg
            .get("delete_rewrite")
            .unwrap()
            .call(json!({ "domain": "nas.example.com", "answer": "192.0.2.50" }))
            .await
            .unwrap();
        assert_eq!(del["ok"], true);

        let prot = reg
            .get("toggle_protection")
            .unwrap()
            .call(
                json!({ "enabled": false, "duration_ms": 600000, "confirm_protection_off": true }),
            )
            .await
            .unwrap();
        assert_eq!(prot["ok"], true);

        let filt = reg
            .get("toggle_filtering")
            .unwrap()
            .call(json!({ "enabled": true }))
            .await
            .unwrap();
        assert_eq!(filt["ok"], true);

        let rule = reg
            .get("add_custom_rule")
            .unwrap()
            .call(json!({ "rule": "||ads.example.com^" }))
            .await
            .unwrap();
        assert_eq!(rule["total_rules"], 2);

        // Invalid rewrite domain/answer rejected
        assert!(reg
            .get("add_rewrite")
            .unwrap()
            .call(json!({ "domain": "bad domain!", "answer": "192.0.2.50" }))
            .await
            .is_err());
        assert!(reg
            .get("delete_rewrite")
            .unwrap()
            .call(json!({ "domain": "ok.example.com", "answer": "http://bad" }))
            .await
            .is_err());

        // Control chars in custom rule rejected
        assert!(reg
            .get("add_custom_rule")
            .unwrap()
            .call(json!({ "rule": "||ads.example.com^\n@@||evil.com^" }))
            .await
            .is_err());

        // Non-boolean enabled rejected
        assert!(reg
            .get("toggle_protection")
            .unwrap()
            .call(json!({ "enabled": "yes" }))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn upstream_http_errors_surface_cleanly() {
        let base = spawn_error_adguard().await;
        let client = Arc::new(AdGuardClient::new_for_test(base));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        assert!(reg
            .get("get_status")
            .unwrap()
            .call(json!({}))
            .await
            .is_err());
    }

    /// Without any rule the list can be `null`.
    #[tokio::test]
    async fn the_first_custom_rule_can_be_added() {
        let status = get(|| async { Json(json!({ "user_rules": null })) });
        let app = Router::new()
            .route("/control/filtering/status", status)
            .route("/control/filtering/set_rules", post(|| async { "OK" }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, Arc::new(AdGuardClient::new_for_test(base)));
        let tool = reg.get("add_custom_rule").unwrap();
        let added = tool.call(json!({ "rule": "||ads.example.com^" })).await;
        assert_eq!(added.unwrap()["total_rules"], 1);
    }

    #[tokio::test]
    async fn all_tools_reject_unknown_field_with_zero_upstream_calls() {
        let (base, _port, hits) = mcp_core::test_support::spawn_counting_tcp_upstream().await;
        let client = Arc::new(AdGuardClient::new_for_test(base));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        mcp_core::test_support::assert_all_tools_enforce_schema(crate::SERVICE_NAME, &reg, &hits)
            .await;
    }

    fn marked_answer(path: &str) -> Value {
        match path.trim_start_matches("/control/") {
            "status" => json!({
                "version": "v0.107.55", "running": true, "dns_addresses": ["192.0.2.53"],
                "protection_enabled": false, "protection_disabled_duration": 540000
            }),
            "stats" => json!({
                "num_dns_queries": 1000, "dns_queries": [5, 6],
                "top_clients": [{ "hockey-tablet": 9 }],
                "top_queried_domains": [{ "token.example.com": 400 }, { "keyvalueservice.example.com": 380 }],
                "top_upstreams_avg_time": [{ "tls://dns.example.com": 0.01 }]
            }),
            "querylog" => json!({
                "oldest": "2026-12-21T00:00:00Z",
                "data": [{
                    "question": { "name": "video.example.com", "type": "A" },
                    "answer": [{ "type": "A", "value": "192.0.2.9", "ttl": 55 }],
                    "client": "192.0.2.4", "client_info": { "name": "Tablet", "whois": {} },
                    "reason": "FilteredBlockedService", "service_name": "example-video",
                    "rules": [{ "filter_list_id": 1, "text": "||video.example.com^" }]
                }]
            }),
            "filtering/status" => json!({
                "enabled": true, "interval": 72, "user_rules": ["||tracker.example^"],
                "filters": [
                    { "id": 1, "name": "public", "url": "https://lists.example.com/a.txt", "rules_count": 7 },
                    { "id": 2, "url": format!("https://me:{MARKER}@lists.example.com/b.txt?token={MARKER}") }
                ]
            }),
            "rewrite/list" => json!([{ "domain": "app.example.com", "answer": "192.0.2.10" }]),
            "blocked_services/get" => json!({
                "ids": ["example-video"], "schedule": { "time_zone": "UTC", "mon": { "start": 0, "end": 60000 } }
            }),
            _ => panic!("no answer for {path}"),
        }
    }

    #[tokio::test]
    async fn a_web_page_is_an_error() {
        let upstream = MarkedUpstream::spawn(|_| json!("<!doctype html>"), &[]).await;
        let client = Arc::new(AdGuardClient::new_for_test(upstream.base.clone()));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        let rewrite = json!({ "domain": "app.example.com", "answer": "192.0.2.10" });
        for (tool, args) in [("list_rewrites", json!({})), ("add_rewrite", rewrite)] {
            let error = reg.get(tool).unwrap().call(args).await.unwrap_err();
            assert!(error.to_string().contains("web page"), "{tool}: {error}");
        }
    }

    #[tokio::test]
    async fn read_tools_show_their_fields_and_no_secret() {
        let upstream = MarkedUpstream::spawn_checked(
            marked_answer,
            &[],
            OPENAPI,
            json!({ "search": "a", "reason": "FilteredBlackList" }),
        )
        .await;
        let client = Arc::new(AdGuardClient::new_for_test(upstream.base.clone()));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        assert_answers(
            &reg,
            &upstream,
            &[
                ("get_status", json!({}), Some("")),
                ("get_stats", json!({}), Some("/dns_queries")),
                ("get_query_log", json!({}), Some("")),
                ("get_filtering_status", json!({}), Some("")),
                ("list_rewrites", json!({}), Some("")),
                ("get_blocked_services", json!({}), Some("")),
            ],
        )
        .await;
        let stats = reg.get("get_stats").unwrap().call(json!({})).await;
        assert_eq!(
            stats.unwrap()["top_queried_domains"],
            json!([
                { "name": "token.example.com", "value": 400 },
                { "name": "keyvalueservice.example.com", "value": 380 }
            ])
        );
    }

    #[tokio::test]
    async fn a_broken_answer_is_an_error_and_no_write_follows() {
        let upstream = BrokenUpstream::spawn().await;
        let client = Arc::new(AdGuardClient::new_for_test(upstream.base.clone()));
        assert_health(&*client, &upstream, &["", "OK\n"]).await;
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        assert_broken_answers(&reg, &upstream, &[]).await;
    }

    /// What the fake was asked, as method, path with query, and body.
    type Seen = Arc<Mutex<Vec<(String, String, Value)>>>;

    fn writes(seen: &Seen) -> Vec<(String, String, Value)> {
        seen.lock()
            .unwrap()
            .iter()
            .filter(|(method, _, _)| method != "GET")
            .cloned()
            .collect()
    }

    /// Answers follow the published AdGuard Home OpenAPI file 1.0.3, read on 24 December 2026.
    /// `response_status` is the older query-log filter, kept in `openapi/unpublished.json`.
    async fn spawn_recording(status: Value, filtering: Value) -> (String, Seen) {
        let seen: Seen = Arc::new(Mutex::new(Vec::new()));
        let log = |seen: &Seen, method: &str, path: String, body: Value| {
            seen.lock().unwrap().push((method.to_string(), path, body));
        };
        let app = Router::new()
            .route(
                "/control/status",
                get({
                    let seen = Arc::clone(&seen);
                    let status = status.clone();
                    move || {
                        let seen = Arc::clone(&seen);
                        let status = status.clone();
                        async move {
                            log(&seen, "GET", "/control/status".into(), Value::Null);
                            Json(status)
                        }
                    }
                }),
            )
            .route(
                "/control/filtering/status",
                get({
                    let seen = Arc::clone(&seen);
                    let filtering = filtering.clone();
                    move || {
                        let seen = Arc::clone(&seen);
                        let filtering = filtering.clone();
                        async move {
                            log(
                                &seen,
                                "GET",
                                "/control/filtering/status".into(),
                                Value::Null,
                            );
                            Json(filtering)
                        }
                    }
                }),
            )
            .route(
                "/control/querylog",
                get({
                    let seen = Arc::clone(&seen);
                    move |uri: Uri| {
                        let seen = Arc::clone(&seen);
                        async move {
                            log(&seen, "GET", uri.to_string(), Value::Null);
                            Json(json!({ "data": [{ "question": { "name": "example.com" } }] }))
                        }
                    }
                }),
            )
            .route(
                "/control/protection",
                post({
                    let seen = Arc::clone(&seen);
                    move |Json(body): Json<Value>| {
                        let seen = Arc::clone(&seen);
                        async move {
                            log(&seen, "POST", "/control/protection".into(), body);
                            "OK"
                        }
                    }
                }),
            )
            .route(
                "/control/filtering/config",
                post({
                    let seen = Arc::clone(&seen);
                    move |Json(body): Json<Value>| {
                        let seen = Arc::clone(&seen);
                        async move {
                            log(&seen, "POST", "/control/filtering/config".into(), body);
                            "OK"
                        }
                    }
                }),
            )
            .route(
                "/control/filtering/set_rules",
                post({
                    let seen = Arc::clone(&seen);
                    move |Json(body): Json<Value>| {
                        let seen = Arc::clone(&seen);
                        async move {
                            log(&seen, "POST", "/control/filtering/set_rules".into(), body);
                            "OK"
                        }
                    }
                }),
            );
        (serve(checked(OPENAPI, app)).await, seen)
    }

    fn registry(base: String) -> ToolRegistry {
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, Arc::new(AdGuardClient::new_for_test(base)));
        reg
    }

    async fn call_tool(reg: &ToolRegistry, name: &str, args: Value) -> Result<Value, String> {
        let req = JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(1)),
            method: "tools/call".into(),
            params: Some(json!({ "name": name, "arguments": args })),
        };
        let answer = reg.dispatch("test", "0.1.0", req).await.unwrap();
        if let Some(error) = answer.error {
            return Err(error.message);
        }
        let result = answer.result.expect("result");
        if result["isError"] == true {
            let text = result["content"][0]["text"].as_str().unwrap_or("");
            return Err(text.to_string());
        }
        Ok(result)
    }

    fn filtering_now() -> Value {
        json!({
            "enabled": true,
            "interval": 72,
            "user_rules": ["||keep.example.com^", "||also.example.com^"]
        })
    }

    fn protection_now() -> Value {
        json!({ "protection_enabled": true, "protection_disabled_duration": 0 })
    }

    /// A list that cannot be read is not treated as empty, or the write would drop the rules that are there.
    #[tokio::test]
    async fn adding_a_rule_is_refused_when_the_current_list_cannot_be_read() {
        for filtering in [
            json!({ "enabled": true, "interval": 72 }),
            json!({ "enabled": true, "interval": 72, "user_rules": "||keep.example.com^" }),
            json!({ "enabled": true, "interval": 72, "user_rules": [1] }),
        ] {
            let (base, seen) = spawn_recording(protection_now(), filtering).await;
            let error = registry(base)
                .get("add_custom_rule")
                .unwrap()
                .call(json!({ "rule": "||ads.example.com^" }))
                .await
                .unwrap_err()
                .to_string();
            assert!(error.contains("nothing was sent"), "{error}");
            assert!(writes(&seen).is_empty(), "{seen:?}");
        }
    }

    #[tokio::test]
    async fn adding_a_rule_keeps_the_rules_that_are_already_there() {
        let (base, seen) = spawn_recording(protection_now(), filtering_now()).await;
        let added = registry(base)
            .get("add_custom_rule")
            .unwrap()
            .call(json!({ "rule": "||ads.example.com^" }))
            .await
            .unwrap();
        assert_eq!(added["total_rules"], 3);
        assert_eq!(
            writes(&seen)[0].2["rules"],
            json!([
                "||keep.example.com^",
                "||also.example.com^",
                "||ads.example.com^"
            ])
        );
    }

    /// Without a new interval the write sends the one AdGuard Home has now, here 72 hours.
    #[tokio::test]
    async fn toggle_filtering_keeps_the_current_interval_when_none_is_given() {
        let (base, seen) = spawn_recording(protection_now(), filtering_now()).await;
        registry(base)
            .get("toggle_filtering")
            .unwrap()
            .call(json!({ "enabled": false }))
            .await
            .unwrap();
        assert_eq!(
            writes(&seen)[0].2,
            json!({ "enabled": false, "interval": 72 })
        );
    }

    #[tokio::test]
    async fn toggle_filtering_sends_the_interval_that_was_asked() {
        let (base, seen) = spawn_recording(protection_now(), filtering_now()).await;
        registry(base)
            .get("toggle_filtering")
            .unwrap()
            .call(json!({ "enabled": true, "interval_hours": 12 }))
            .await
            .unwrap();
        assert_eq!(
            writes(&seen)[0].2,
            json!({ "enabled": true, "interval": 12 })
        );
    }

    #[tokio::test]
    async fn toggle_filtering_sends_nothing_when_the_current_interval_cannot_be_read() {
        let (base, seen) = spawn_recording(
            protection_now(),
            json!({ "enabled": true, "user_rules": [] }),
        )
        .await;
        let error = registry(base)
            .get("toggle_filtering")
            .unwrap()
            .call(json!({ "enabled": false }))
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("nothing was sent"), "{error}");
        assert!(writes(&seen).is_empty(), "{seen:?}");
    }

    #[tokio::test]
    async fn switching_protection_off_needs_a_confirm() {
        let (base, seen) = spawn_recording(protection_now(), filtering_now()).await;
        let reg = registry(base);
        for args in [
            json!({ "enabled": false }),
            json!({ "enabled": false, "confirm_protection_off": false }),
            json!({ "enabled": false, "duration_ms": 600000 }),
        ] {
            let error = reg
                .get("toggle_protection")
                .unwrap()
                .call(args)
                .await
                .unwrap_err()
                .to_string();
            assert!(error.contains("confirm_protection_off=true"), "{error}");
        }
        assert!(writes(&seen).is_empty(), "{seen:?}");

        reg.get("toggle_protection")
            .unwrap()
            .call(json!({ "enabled": true }))
            .await
            .unwrap();
        assert_eq!(writes(&seen)[0].2, json!({ "enabled": true }));

        reg.get("toggle_protection")
            .unwrap()
            .call(json!({
                "enabled": false,
                "duration_ms": 600000,
                "confirm_protection_off": true
            }))
            .await
            .unwrap();
        assert_eq!(
            writes(&seen)[1].2,
            json!({ "enabled": false, "duration": 600000 })
        );
    }

    #[tokio::test]
    async fn the_query_log_takes_reason_next_to_response_status() {
        let (base, seen) = spawn_recording(protection_now(), filtering_now()).await;
        let reg = registry(base.clone());
        call_tool(
            &reg,
            "get_query_log",
            json!({ "reason": "FilteredBlackList", "limit": 10 }),
        )
        .await
        .unwrap();
        call_tool(
            &reg,
            "get_query_log",
            json!({ "reason": ["Rewrite", "FilteredSafeSearch"], "limit": 10 }),
        )
        .await
        .unwrap();
        call_tool(
            &reg,
            "get_query_log",
            json!({ "response_status": "blocked", "limit": 10 }),
        )
        .await
        .unwrap();
        let asked: Vec<String> = seen
            .lock()
            .unwrap()
            .iter()
            .map(|(_, path, _)| path.clone())
            .collect();
        assert!(
            asked
                .iter()
                .any(|path| path.contains("reason=FilteredBlackList")),
            "{asked:?}"
        );
        assert!(
            asked.iter().any(|path| path.contains("reason=Rewrite")
                && path.contains("reason=FilteredSafeSearch")),
            "{asked:?}"
        );
        assert!(
            asked
                .iter()
                .any(|path| path.contains("response_status=blocked")),
            "{asked:?}"
        );

        let before = seen.lock().unwrap().len();
        let both = call_tool(
            &reg,
            "get_query_log",
            json!({ "reason": "FilteredBlackList", "response_status": "blocked" }),
        )
        .await
        .unwrap_err();
        assert!(both.contains("not both"), "{both}");
        let unknown = call_tool(&reg, "get_query_log", json!({ "reason": "blocked" }))
            .await
            .unwrap_err();
        assert!(
            unknown.contains("reason") || unknown.contains("Invalid"),
            "{unknown}"
        );
        assert_eq!(seen.lock().unwrap().len(), before);
    }

    /// The tool knows `duration_ms`. `duration_minutes` is not a pause of ten minutes.
    #[tokio::test]
    async fn duration_minutes_is_refused_and_duration_ms_is_sent() {
        let (base, seen) = spawn_recording(protection_now(), filtering_now()).await;
        let reg = registry(base);
        let refused = call_tool(
            &reg,
            "toggle_protection",
            json!({
                "enabled": false,
                "duration_minutes": 10,
                "confirm_protection_off": true
            }),
        )
        .await
        .unwrap_err();
        assert!(refused.contains("duration_minutes"), "{refused}");
        assert!(writes(&seen).is_empty(), "{seen:?}");

        call_tool(
            &reg,
            "toggle_protection",
            json!({
                "enabled": false,
                "duration_ms": 600000,
                "confirm_protection_off": true
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            writes(&seen)[0].2,
            json!({ "enabled": false, "duration": 600000 })
        );
    }
}
