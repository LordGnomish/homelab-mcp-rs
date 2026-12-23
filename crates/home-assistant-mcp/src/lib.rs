pub mod client;
pub mod config;
pub mod tools;
pub mod validate;

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::{Arc, Mutex};

    use axum::body::Body;
    use axum::extract::{Path, Query, State};
    use axum::http::{header, HeaderMap, Request, StatusCode};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use http_body_util::BodyExt;
    use mcp_core::audit::AuditLogger;
    use mcp_core::error::McpError;
    use mcp_core::protocol::ToolRegistry;
    use mcp_core::server::{build_router, ServerConfig};
    use serde_json::{json, Value};
    use tower::ServiceExt;

    use crate::client::{HomeAssistantClient, HomeAssistantHealthProbe};
    use crate::config::{HomeAssistantConfig, SERVICE_NAME, SERVICE_VERSION};
    use crate::tools::{register_tools, TOOL_COUNT};
    use crate::validate::{
        is_sensitive_domain, sanitize_log_line, validate_domain, validate_entity_id,
        validate_event_type,
    };

    const MOCK_HA_TOKEN: &str = "example-ha-long-lived-token-12345";

    #[derive(Default, Clone)]
    struct MockHaState {
        calls: Arc<Mutex<Vec<String>>>,
    }

    fn verify_bearer(headers: &HeaderMap) -> Result<(), StatusCode> {
        let got = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if got == format!("Bearer {MOCK_HA_TOKEN}") {
            Ok(())
        } else {
            Err(StatusCode::UNAUTHORIZED)
        }
    }

    async fn spawn_mock_ha() -> (String, MockHaState) {
        let state = MockHaState::default();

        let app = Router::new()
            .route(
                "/api/",
                get(|headers: HeaderMap| async move {
                    if verify_bearer(&headers).is_err() {
                        return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Unauthorized" })));
                    }
                    (StatusCode::OK, Json(json!({ "message": "API running." })))
                }),
            )
            .route(
                "/api/config",
                get(|headers: HeaderMap| async move {
                    if verify_bearer(&headers).is_err() {
                        return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Unauthorized" })));
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "location_name": "Example Home",
                            "version": "2026.12.0",
                            "time_zone": "UTC"
                        })),
                    )
                }),
            )
            .route(
                "/api/states",
                get(|headers: HeaderMap| async move {
                    if verify_bearer(&headers).is_err() {
                        return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Unauthorized" })));
                    }
                    (
                        StatusCode::OK,
                        Json(json!([
                            { "entity_id": "light.living_room", "state": "on" },
                            { "entity_id": "light.kitchen", "state": "off" },
                            { "entity_id": "sensor.outdoor_temperature", "state": "12.5" }
                        ])),
                    )
                }),
            )
            .route(
                "/api/states/{entity_id}",
                get(
                    |headers: HeaderMap, Path(entity_id): Path<String>| async move {
                        if verify_bearer(&headers).is_err() {
                            return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Unauthorized" })));
                        }
                        if entity_id == "light.missing" {
                            return (StatusCode::NOT_FOUND, Json(json!({ "message": "Entity not found." })));
                        }
                        (
                            StatusCode::OK,
                            Json(json!({ "entity_id": entity_id, "state": "on" })),
                        )
                    },
                ),
            )
            .route(
                "/api/services",
                get(|headers: HeaderMap| async move {
                    if verify_bearer(&headers).is_err() {
                        return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Unauthorized" })));
                    }
                    (
                        StatusCode::OK,
                        Json(json!([
                            { "domain": "light", "services": { "turn_on": {}, "turn_off": {} } },
                            { "domain": "lock", "services": { "lock": {}, "unlock": {} } }
                        ])),
                    )
                }),
            )
            .route(
                "/api/history/period",
                get(
                    |headers: HeaderMap, Query(params): Query<std::collections::HashMap<String, String>>| async move {
                        if verify_bearer(&headers).is_err() {
                            return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Unauthorized" })));
                        }
                        (
                            StatusCode::OK,
                            Json(json!([[{ "entity_id": params.get("filter_entity_id"), "state": "on" }]])),
                        )
                    },
                ),
            )
            .route(
                "/api/logbook",
                get(|headers: HeaderMap| async move {
                    if verify_bearer(&headers).is_err() {
                        return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Unauthorized" })));
                    }
                    (
                        StatusCode::OK,
                        Json(json!([{ "entity_id": "light.living_room", "state": "on" }])),
                    )
                }),
            )
            .route(
                "/api/calendars",
                get(|headers: HeaderMap| async move {
                    if verify_bearer(&headers).is_err() {
                        return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Unauthorized" })));
                    }
                    (
                        StatusCode::OK,
                        Json(json!([{ "entity_id": "calendar.family", "name": "Family" }])),
                    )
                }),
            )
            .route(
                "/api/calendars/{entity_id}",
                get(
                    |headers: HeaderMap, Path(entity_id): Path<String>| async move {
                        if verify_bearer(&headers).is_err() {
                            return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Unauthorized" })));
                        }
                        (
                            StatusCode::OK,
                            Json(json!([{ "summary": "Maintenance", "calendar": entity_id }])),
                        )
                    },
                ),
            )
            .route(
                "/api/template",
                post(|headers: HeaderMap, Json(body): Json<Value>| async move {
                    if verify_bearer(&headers).is_err() {
                        return (StatusCode::UNAUTHORIZED, "Unauthorized".to_string());
                    }
                    let tpl = body["template"].as_str().unwrap_or("");
                    (StatusCode::OK, format!("rendered:{tpl}"))
                }),
            )
            .route(
                "/api/config/core/check_config",
                post(|headers: HeaderMap| async move {
                    if verify_bearer(&headers).is_err() {
                        return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Unauthorized" })));
                    }
                    (StatusCode::OK, Json(json!({ "result": "valid", "errors": null })))
                }),
            )
            .route(
                "/api/error_log",
                get(|headers: HeaderMap| async move {
                    if verify_bearer(&headers).is_err() {
                        return (StatusCode::UNAUTHORIZED, "Unauthorized".to_string());
                    }
                    (
                        StatusCode::OK,
                        "2026-12-21 10:00:00 WARNING (MainThread) [test] slow sensor
                         2026-12-21 10:01:00 ERROR (MainThread) [test] failed with Bearer super-secret-xyz and api_key=abc123
                         2026-12-21 10:02:00 CRITICAL (MainThread) [test] critical issue
"
                            .to_string(),
                    )
                }),
            )
            .route(
                "/api/services/{domain}/{service}",
                post(
                    |State(st): State<MockHaState>,
                     headers: HeaderMap,
                     Path((domain, service)): Path<(String, String)>,
                     Json(body): Json<Value>| async move {
                        if verify_bearer(&headers).is_err() {
                            return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Unauthorized" })));
                        }
                        st.calls
                            .lock()
                            .unwrap()
                            .push(format!("POST /api/services/{domain}/{service} {body}"));
                        (StatusCode::OK, Json(json!([{ "called": format!("{domain}.{service}") }])))
                    },
                ),
            )
            .route(
                "/api/events/{event_type}",
                post(
                    |State(st): State<MockHaState>,
                     headers: HeaderMap,
                     Path(event_type): Path<String>,
                     Json(body): Json<Value>| async move {
                        if verify_bearer(&headers).is_err() {
                            return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Unauthorized" })));
                        }
                        st.calls
                            .lock()
                            .unwrap()
                            .push(format!("POST /api/events/{event_type} {body}"));
                        (StatusCode::OK, Json(json!({ "message": format!("Event {event_type} fired.") })))
                    },
                ),
            )
            .with_state(state.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}"), state)
    }

    fn build_test_registry(
        base_url: String,
        token: &str,
        audit: AuditLogger,
    ) -> (ToolRegistry, HomeAssistantClient) {
        let cfg = HomeAssistantConfig {
            base_url,
            token: token.to_string(),
            tls_fingerprint: None,
            timeout_secs: 5,
        };
        let client = HomeAssistantClient::new(cfg).unwrap();
        let mut reg = ToolRegistry::new();
        register_tools(&mut reg, client.clone(), audit);
        (reg, client)
    }

    #[test]
    fn validators_and_sanitization_work() {
        assert_eq!(validate_domain("light").unwrap(), "light");
        assert!(validate_domain("Light").is_err());
        assert!(validate_domain("../etc").is_err());

        assert_eq!(
            validate_entity_id("light.living_room").unwrap(),
            "light.living_room"
        );
        assert!(validate_entity_id("no_dot").is_err());
        assert!(validate_entity_id("light.bad/path").is_err());

        assert_eq!(
            validate_event_type("custom.event_1").unwrap(),
            "custom.event_1"
        );
        assert!(validate_event_type("bad event").is_err());

        assert!(is_sensitive_domain("lock"));
        assert!(is_sensitive_domain("alarm_control_panel"));
        assert!(is_sensitive_domain("valve"));
        assert!(is_sensitive_domain("siren"));
        assert!(is_sensitive_domain("water_heater"));
        assert!(is_sensitive_domain("homeassistant"));
        assert!(!is_sensitive_domain("light"));

        let sanitized = sanitize_log_line("failed Bearer tok12345 password=mysecret");
        assert!(!sanitized.contains("tok12345"));
        assert!(!sanitized.contains("mysecret"));
        assert!(sanitized.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn registry_has_16_tools_with_correct_annotations() {
        let (base_url, _) = spawn_mock_ha().await;
        let (reg, _) = build_test_registry(base_url, MOCK_HA_TOKEN, AuditLogger::new(SERVICE_NAME));
        assert_eq!(reg.len(), TOOL_COUNT);
        let defs = reg.list();
        let ro_count = defs
            .iter()
            .filter(|d| d.annotations.read_only_hint && !d.annotations.destructive_hint)
            .count();
        let write_count = defs
            .iter()
            .filter(|d| !d.annotations.read_only_hint && d.annotations.destructive_hint)
            .count();
        assert_eq!(ro_count, 11);
        assert_eq!(write_count, 5);
    }

    #[tokio::test]
    async fn read_only_tools_and_filters_work() {
        let (base_url, _) = spawn_mock_ha().await;
        let (reg, _) = build_test_registry(base_url, MOCK_HA_TOKEN, AuditLogger::new(SERVICE_NAME));

        let cfg = reg
            .get("get_config")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert_eq!(cfg["location_name"], "Example Home");

        let lights = reg
            .get("list_states")
            .unwrap()
            .call(json!({ "domain": "light", "prefix": "light.living" }))
            .await
            .unwrap();
        assert_eq!(lights["total"], 1);
        assert_eq!(lights["states"][0]["entity_id"], "light.living_room");

        let st = reg
            .get("get_state")
            .unwrap()
            .call(json!({ "entity_id": "light.living_room" }))
            .await
            .unwrap();
        assert_eq!(st["state"], "on");

        let missing = reg
            .get("get_state")
            .unwrap()
            .call(json!({ "entity_id": "light.missing" }))
            .await;
        assert!(matches!(missing, Err(McpError::NotFound(_))));

        let svcs = reg
            .get("list_services")
            .unwrap()
            .call(json!({ "domain": "light" }))
            .await
            .unwrap();
        assert_eq!(svcs["count"], 1);

        let hist = reg
            .get("get_history")
            .unwrap()
            .call(json!({ "entity_id": "light.living_room" }))
            .await
            .unwrap();
        assert!(hist.is_array());

        let logbook = reg
            .get("get_logbook")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert!(logbook.is_array());

        let cals = reg
            .get("list_calendars")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert_eq!(cals["count"], 1);

        let events = reg
            .get("get_calendar_events")
            .unwrap()
            .call(json!({
                "entity_id": "calendar.family",
                "start": "2026-12-21T00:00:00Z",
                "end": "2026-12-22T00:00:00Z"
            }))
            .await
            .unwrap();
        assert_eq!(events["count"], 1);

        let tpl = reg
            .get("render_template")
            .unwrap()
            .call(json!({ "template": "{{ 1 + 1 }}" }))
            .await
            .unwrap();
        assert_eq!(tpl["rendered"], "rendered:{{ 1 + 1 }}");

        let chk = reg
            .get("check_config")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert_eq!(chk["result"], "valid");

        let err_log = reg
            .get("list_error_log_summary")
            .unwrap()
            .call(json!({ "max_lines": 10 }))
            .await
            .unwrap();
        assert_eq!(err_log["warning_count"], 1);
        assert_eq!(err_log["error_count"], 1);
        assert_eq!(err_log["critical_count"], 1);
        let tail_str = serde_json::to_string(&err_log["tail"]).unwrap();
        assert!(!tail_str.contains("super-secret-xyz"));
        assert!(!tail_str.contains("abc123"));
        assert!(tail_str.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn sensitive_domain_guard_and_write_tools_emit_audit_logs() {
        let (base_url, mock) = spawn_mock_ha().await;
        // Private, per-crate directory under the build tree (never the shared system temp dir).
        let audit_dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-audit");
        std::fs::create_dir_all(&audit_dir).unwrap();
        let audit_path = audit_dir.join(format!("ha-mcp-audit-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&audit_path);
        let audit = AuditLogger::with_file(SERVICE_NAME, audit_path.clone());
        let (reg, _) = build_test_registry(base_url, MOCK_HA_TOKEN, audit);

        // Sensitive domain blocked without confirm_sensitive=true
        let blocked = reg
            .get("call_service")
            .unwrap()
            .call(json!({
                "domain": "lock",
                "service": "unlock",
                "entity_id": "lock.front_door"
            }))
            .await;
        assert!(matches!(blocked, Err(McpError::Forbidden(_))));

        // Sensitive domain allowed with confirm_sensitive=true
        reg.get("call_service")
            .unwrap()
            .call(json!({
                "domain": "lock",
                "service": "lock",
                "entity_id": "lock.front_door",
                "confirm_sensitive": true
            }))
            .await
            .unwrap();

        // Non-sensitive domain works without confirm_sensitive
        reg.get("call_service")
            .unwrap()
            .call(json!({
                "domain": "light",
                "service": "turn_on",
                "entity_id": "light.living_room",
                "service_data": { "brightness_pct": 60 }
            }))
            .await
            .unwrap();

        reg.get("fire_event")
            .unwrap()
            .call(json!({ "event_type": "scene_updated", "event_data": { "source": "mcp" } }))
            .await
            .unwrap();

        reg.get("trigger_automation")
            .unwrap()
            .call(json!({ "entity_id": "automation.evening_lights" }))
            .await
            .unwrap();

        reg.get("run_script")
            .unwrap()
            .call(json!({ "entity_id": "script.movie_mode" }))
            .await
            .unwrap();

        reg.get("set_input_helper")
            .unwrap()
            .call(json!({ "entity_id": "input_boolean.guest_mode", "value": true }))
            .await
            .unwrap();
        reg.get("set_input_helper")
            .unwrap()
            .call(json!({ "entity_id": "input_number.target_temp", "value": 21.5 }))
            .await
            .unwrap();
        reg.get("set_input_helper")
            .unwrap()
            .call(json!({ "entity_id": "input_select.house_mode", "value": "eco" }))
            .await
            .unwrap();
        reg.get("set_input_helper")
            .unwrap()
            .call(json!({ "entity_id": "input_text.status_note", "value": "ok" }))
            .await
            .unwrap();

        // Reject wrong domain for set_input_helper
        assert!(reg
            .get("set_input_helper")
            .unwrap()
            .call(json!({ "entity_id": "light.living_room", "value": true }))
            .await
            .is_err());

        let calls = mock.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 9);

        let audit_contents = std::fs::read_to_string(&audit_path).unwrap();
        let audit_lines: Vec<&str> = audit_contents.lines().collect();
        assert_eq!(audit_lines.len(), 9);
        for line in audit_lines {
            let parsed: Value = serde_json::from_str(line).unwrap();
            assert_eq!(parsed["service"], SERVICE_NAME);
            assert_eq!(parsed["outcome"], "ok");
        }
        let _ = std::fs::remove_file(&audit_path);
    }

    #[tokio::test]
    async fn unauthorized_upstream_token_and_healthz_behave_correctly() {
        let (base_url, _) = spawn_mock_ha().await;
        let (reg_bad, client_bad) = build_test_registry(
            base_url.clone(),
            "wrong-token",
            AuditLogger::new(SERVICE_NAME),
        );
        let err = reg_bad
            .get("get_config")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap_err();
        assert!(matches!(err, McpError::Upstream { status: 401, .. }));
        assert!(!client_bad.check_health().await);

        let (reg_ok, client_ok) =
            build_test_registry(base_url, MOCK_HA_TOKEN, AuditLogger::new(SERVICE_NAME));
        let cfg = ServerConfig::with_defaults(
            SERVICE_NAME,
            SERVICE_VERSION,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8774),
            "example-mcp-token-123456",
        );
        let app = build_router(
            cfg,
            reg_ok,
            Arc::new(HomeAssistantHealthProbe::new(client_ok)),
        );
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .header(header::HOST, "127.0.0.1:8774")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["status"], "ok");
        assert_eq!(body["service"], SERVICE_NAME);
        assert_eq!(body["tool_count"], TOOL_COUNT);
        assert_eq!(body["upstream_ok"], true);
    }

    #[tokio::test]
    async fn all_sensitive_domains_are_blocked_without_explicit_confirmation() {
        let (base_url, mock) = spawn_mock_ha().await;
        let (reg, _) = build_test_registry(base_url, MOCK_HA_TOKEN, AuditLogger::new(SERVICE_NAME));

        for domain in [
            "lock",
            "alarm_control_panel",
            "cover",
            "valve",
            "siren",
            "water_heater",
            "homeassistant",
            "hassio",
            "update",
        ] {
            let res = reg
                .get("call_service")
                .unwrap()
                .call(json!({
                    "domain": domain,
                    "service": "toggle",
                    "confirm_sensitive": false
                }))
                .await;
            assert!(
                matches!(res, Err(McpError::Forbidden(_))),
                "expected domain {domain} to require confirm_sensitive=true"
            );
        }
        assert!(mock.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn mcp_endpoint_enforces_auth_and_dispatches_tools_list() {
        let (base_url, _) = spawn_mock_ha().await;
        let (reg, client) =
            build_test_registry(base_url, MOCK_HA_TOKEN, AuditLogger::new(SERVICE_NAME));
        let cfg = ServerConfig::with_defaults(
            SERVICE_NAME,
            SERVICE_VERSION,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8774),
            "example-mcp-token-123456",
        );
        let app = build_router(cfg, reg, Arc::new(HomeAssistantHealthProbe::new(client)));

        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header(header::HOST, "127.0.0.1:8774")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let ok = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header(header::HOST, "127.0.0.1:8774")
                    .header(header::AUTHORIZATION, "Bearer example-mcp-token-123456")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        let bytes = ok.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            body["result"]["tools"].as_array().unwrap().len(),
            TOOL_COUNT
        );
    }

    #[tokio::test]
    async fn all_tools_reject_unknown_field_with_zero_upstream_calls() {
        let (base, _port, hits) = mcp_core::test_support::spawn_counting_tcp_upstream().await;
        let (reg, _client) =
            build_test_registry(base, "example-ha-token", AuditLogger::new(SERVICE_NAME));
        mcp_core::test_support::assert_all_tools_enforce_schema(SERVICE_NAME, &reg, &hits).await;
    }
}
