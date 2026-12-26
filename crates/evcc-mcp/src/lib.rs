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
    use axum::routing::{delete, get, post};
    use axum::{Json, Router};
    use http_body_util::BodyExt;
    use mcp_core::audit::AuditLogger;
    use mcp_core::protocol::ToolRegistry;
    use mcp_core::server::{build_router, ServerConfig};
    use mcp_core::test_support::{
        assert_answers, assert_broken_answers, assert_health, checked, serve, BrokenUpstream,
        MarkedUpstream, R5_SECRET_MARKER as MARKER,
    };
    use serde_json::{json, Value};
    use tower::ServiceExt;

    use crate::client::{EvccClient, EvccHealthProbe};
    use crate::config::{EvccConfig, SERVICE_NAME, SERVICE_VERSION};
    use crate::tools::{register_tools, TOOL_COUNT};
    use crate::validate::{
        validate_cost, validate_current, validate_energy_kwh, validate_iso_timestamp,
        validate_loadpoint_id, validate_mode, validate_phases, validate_repeating_plans,
        validate_soc, validate_time_hhmm, validate_timezone, validate_vehicle_name,
    };

    const OPENAPI: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/openapi");

    #[derive(Default, Clone)]
    struct MockState {
        calls: Arc<Mutex<Vec<String>>>,
        repeating_plans_bodies: Arc<Mutex<Vec<(String, Value)>>>,
        expected_bearer: Option<String>,
        evcc_state: Value,
    }

    fn sample_evcc_state() -> Value {
        serde_json::from_str(
            r#"{
            "siteTitle": "Example Home",
            "version": "0.200.0",
            "currency": "EUR",
            "pvPower": 4200,
            "gridPower": -1500,
            "homePower": 800,
            "greenShareHome": 100.0,
            "greenShareLoadpoints": 85.0,
            "battery": {
                "soc": 78,
                "power": -1900,
                "capacity": 10.2
            },
            "batteryMode": "normal",
            "prioritySoc": 60,
            "bufferSoc": 80,
            "bufferStartSoc": 90,
            "batteryDischargeControl": true,
            "batteryGridChargeActive": false,
            "batteryGridChargeLimit": 0.15,
            "residualPower": 100,
            "smartCostType": "price",
            "smartCostAvailable": true,
            "tariffGrid": 0.28,
            "tariffFeedIn": 0.08,
            "tariffCo2": 180.0,
            "vehicles": {
                "vehicle_1": {
                    "title": "Compact EV",
                    "capacity": 60
                }
            },
            "loadpoints": [
                {
                    "title": "Garage Wallbox",
                    "mode": "pv",
                    "chargePower": 3600,
                    "connected": true,
                    "charging": true,
                    "enabled": true,
                    "vehicleName": "vehicle_1",
                    "vehicleSoc": 64,
                    "vehicleRange": 250,
                    "limitSoc": 80,
                    "effectiveLimitSoc": 80,
                    "limitEnergy": 0,
                    "chargedEnergy": 12400,
                    "minCurrent": 6,
                    "maxCurrent": 16,
                    "phasesConfigured": 3,
                    "phasesActive": 3,
                    "planActive": false,
                    "smartCostActive": false
                }
            ]
        }"#,
        )
        .unwrap()
    }

    fn check_auth(headers: &HeaderMap, state: &MockState) -> Result<(), StatusCode> {
        if let Some(ref expected) = state.expected_bearer {
            let got = headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if got != format!("Bearer {expected}") {
                return Err(StatusCode::UNAUTHORIZED);
            }
        }
        Ok(())
    }

    async fn spawn_mock_evcc(expected_bearer: Option<String>) -> (String, MockState) {
        spawn_mock_evcc_with_state(expected_bearer, sample_evcc_state()).await
    }

    async fn spawn_mock_evcc_with_state(
        expected_bearer: Option<String>,
        evcc_state: Value,
    ) -> (String, MockState) {
        let state = MockState {
            calls: Arc::new(Mutex::new(Vec::new())),
            repeating_plans_bodies: Arc::new(Mutex::new(Vec::new())),
            expected_bearer,
            evcc_state,
        };

        let app = Router::new()
            .route(
                "/api/health",
                get(|State(st): State<MockState>, headers: HeaderMap| async move {
                    if let Err(code) = check_auth(&headers, &st) {
                        return (code, Json(json!({ "error": "unauthorized" })));
                    }
                    (StatusCode::OK, Json(json!({ "status": "ok" })))
                }),
            )
            .route(
                "/api/state",
                get(|State(st): State<MockState>, headers: HeaderMap| async move {
                    if let Err(code) = check_auth(&headers, &st) {
                        return (code, Json(json!({ "error": "unauthorized" })));
                    }
                    st.calls.lock().unwrap().push("GET /api/state".to_string());
                    (StatusCode::OK, Json(st.evcc_state.clone()))
                }),
            )
            .route(
                "/api/sessions",
                get(
                    |State(st): State<MockState>,
                     headers: HeaderMap,
                     Query(params): Query<std::collections::HashMap<String, String>>| async move {
                        if let Err(code) = check_auth(&headers, &st) {
                            return (code, Json(json!({ "error": "unauthorized" })));
                        }
                        st.calls
                            .lock()
                            .unwrap()
                            .push(format!("GET /api/sessions {:?}", params));
                        (
                            StatusCode::OK,
                            Json(json!([
                                { "id": 1, "chargedEnergy": 12.4, "vehicle": "vehicle_1" },
                                { "id": 2, "chargedEnergy": 8.1, "vehicle": "vehicle_1" }
                            ])),
                        )
                    },
                ),
            )
            .route(
                "/api/tariff/{kind}",
                get(
                    |State(st): State<MockState>,
                     headers: HeaderMap,
                     Path(kind): Path<String>| async move {
                        if let Err(code) = check_auth(&headers, &st) {
                            return (code, Json(json!({ "error": "unauthorized" })));
                        }
                        if kind == "co2" {
                            return (StatusCode::NOT_FOUND, Json(json!({ "error": "not configured" })));
                        }
                        (
                            StatusCode::OK,
                            Json(json!({ "rates": [{ "value": 0.25 }] })),
                        )
                    },
                ),
            )
            .route(
                "/api/loadpoints/{id}/mode/{mode}",
                post(
                    |State(st): State<MockState>,
                     headers: HeaderMap,
                     Path((id, mode)): Path<(u32, String)>| async move {
                        if let Err(code) = check_auth(&headers, &st) {
                            return (code, Json(json!({ "error": "unauthorized" })));
                        }
                        st.calls
                            .lock()
                            .unwrap()
                            .push(format!("POST /api/loadpoints/{id}/mode/{mode}"));
                        (StatusCode::OK, Json(json!({ "result": mode })))
                    },
                ),
            )
            .route(
                "/api/loadpoints/{id}/limitsoc/{soc}",
                post(
                    |State(st): State<MockState>,
                     headers: HeaderMap,
                     Path((id, soc)): Path<(u32, u32)>| async move {
                        if let Err(code) = check_auth(&headers, &st) {
                            return (code, Json(json!({ "error": "unauthorized" })));
                        }
                        st.calls
                            .lock()
                            .unwrap()
                            .push(format!("POST /api/loadpoints/{id}/limitsoc/{soc}"));
                        (StatusCode::OK, Json(json!({ "result": soc })))
                    },
                ),
            )
            .route(
                "/api/loadpoints/{id}/limitenergy/{val}",
                post(
                    |State(st): State<MockState>,
                     headers: HeaderMap,
                     Path((id, val)): Path<(u32, String)>| async move {
                        if let Err(code) = check_auth(&headers, &st) {
                            return (code, Json(json!({ "error": "unauthorized" })));
                        }
                        st.calls
                            .lock()
                            .unwrap()
                            .push(format!("POST /api/loadpoints/{id}/limitenergy/{val}"));
                        (StatusCode::OK, Json(json!({ "result": val })))
                    },
                ),
            )
            .route(
                "/api/loadpoints/{id}/mincurrent/{val}",
                post(
                    |State(st): State<MockState>,
                     headers: HeaderMap,
                     Path((id, val)): Path<(u32, String)>| async move {
                        if let Err(code) = check_auth(&headers, &st) {
                            return (code, Json(json!({ "error": "unauthorized" })));
                        }
                        st.calls
                            .lock()
                            .unwrap()
                            .push(format!("POST /api/loadpoints/{id}/mincurrent/{val}"));
                        (StatusCode::OK, Json(json!({ "result": val })))
                    },
                ),
            )
            .route(
                "/api/loadpoints/{id}/maxcurrent/{val}",
                post(
                    |State(st): State<MockState>,
                     headers: HeaderMap,
                     Path((id, val)): Path<(u32, String)>| async move {
                        if let Err(code) = check_auth(&headers, &st) {
                            return (code, Json(json!({ "error": "unauthorized" })));
                        }
                        st.calls
                            .lock()
                            .unwrap()
                            .push(format!("POST /api/loadpoints/{id}/maxcurrent/{val}"));
                        (StatusCode::OK, Json(json!({ "result": val })))
                    },
                ),
            )
            .route(
                "/api/loadpoints/{id}/phases/{phases}",
                post(
                    |State(st): State<MockState>,
                     headers: HeaderMap,
                     Path((id, phases)): Path<(u32, u8)>| async move {
                        if let Err(code) = check_auth(&headers, &st) {
                            return (code, Json(json!({ "error": "unauthorized" })));
                        }
                        st.calls
                            .lock()
                            .unwrap()
                            .push(format!("POST /api/loadpoints/{id}/phases/{phases}"));
                        (StatusCode::OK, Json(json!({ "result": phases })))
                    },
                ),
            )
            .route(
                "/api/loadpoints/{id}/vehicle",
                delete(
                    |State(st): State<MockState>,
                     headers: HeaderMap,
                     Path(id): Path<u32>| async move {
                        if let Err(code) = check_auth(&headers, &st) {
                            return (code, Json(json!({ "error": "unauthorized" })));
                        }
                        st.calls
                            .lock()
                            .unwrap()
                            .push(format!("DELETE /api/loadpoints/{id}/vehicle"));
                        (StatusCode::OK, Json(json!({ "ok": true })))
                    },
                ),
            )
            .route(
                "/api/loadpoints/{id}/vehicle/{name}",
                post(
                    |State(st): State<MockState>,
                     headers: HeaderMap,
                     Path((id, name)): Path<(u32, String)>| async move {
                        if let Err(code) = check_auth(&headers, &st) {
                            return (code, Json(json!({ "error": "unauthorized" })));
                        }
                        st.calls
                            .lock()
                            .unwrap()
                            .push(format!("POST /api/loadpoints/{id}/vehicle/{name}"));
                        (StatusCode::OK, Json(json!({ "result": name })))
                    },
                ),
            )
            .route(
                "/api/vehicles/{name}/plan/soc/{soc}/{time}",
                post(
                    |State(st): State<MockState>,
                     headers: HeaderMap,
                     Path((name, soc, time)): Path<(String, u32, String)>| async move {
                        if let Err(code) = check_auth(&headers, &st) {
                            return (code, Json(json!({ "error": "unauthorized" })));
                        }
                        st.calls
                            .lock()
                            .unwrap()
                            .push(format!("POST /api/vehicles/{name}/plan/soc/{soc}/{time}"));
                        (StatusCode::OK, Json(json!({ "ok": true })))
                    },
                ),
            )
            .route(
                "/api/vehicles/{name}/plan/soc",
                delete(
                    |State(st): State<MockState>,
                     headers: HeaderMap,
                     Path(name): Path<String>| async move {
                        if let Err(code) = check_auth(&headers, &st) {
                            return (code, Json(json!({ "error": "unauthorized" })));
                        }
                        st.calls
                            .lock()
                            .unwrap()
                            .push(format!("DELETE /api/vehicles/{name}/plan/soc"));
                        (StatusCode::OK, Json(json!({ "ok": true })))
                    },
                ),
            )
            .route(
                "/api/vehicles/{name}/plan/repeating",
                post(
                    |State(st): State<MockState>,
                     headers: HeaderMap,
                     Path(name): Path<String>,
                     Json(payload): Json<Value>| async move {
                        if let Err(code) = check_auth(&headers, &st) {
                            return (code, Json(json!({ "error": "unauthorized" })));
                        }
                        st.calls
                            .lock()
                            .unwrap()
                            .push(format!("POST /api/vehicles/{name}/plan/repeating"));
                        st.repeating_plans_bodies
                            .lock()
                            .unwrap()
                            .push((name, payload.clone()));
                        (StatusCode::OK, Json(json!({ "result": payload })))
                    },
                ),
            )
            .route(
                "/api/prioritysoc/{soc}",
                post(
                    |State(st): State<MockState>,
                     headers: HeaderMap,
                     Path(soc): Path<u32>| async move {
                        if let Err(code) = check_auth(&headers, &st) {
                            return (code, Json(json!({ "error": "unauthorized" })));
                        }
                        st.calls
                            .lock()
                            .unwrap()
                            .push(format!("POST /api/prioritysoc/{soc}"));
                        (StatusCode::OK, Json(json!({ "result": soc })))
                    },
                ),
            )
            .route(
                "/api/buffersoc/{soc}",
                post(
                    |State(st): State<MockState>,
                     headers: HeaderMap,
                     Path(soc): Path<u32>| async move {
                        if let Err(code) = check_auth(&headers, &st) {
                            return (code, Json(json!({ "error": "unauthorized" })));
                        }
                        st.calls
                            .lock()
                            .unwrap()
                            .push(format!("POST /api/buffersoc/{soc}"));
                        (StatusCode::OK, Json(json!({ "result": soc })))
                    },
                ),
            )
            .route(
                "/api/batterygridchargelimit",
                delete(|State(st): State<MockState>, headers: HeaderMap| async move {
                    if let Err(code) = check_auth(&headers, &st) {
                        return (code, Json(json!({ "error": "unauthorized" })));
                    }
                    st.calls
                        .lock()
                        .unwrap()
                        .push("DELETE /api/batterygridchargelimit".to_string());
                    (StatusCode::OK, Json(json!({ "ok": true })))
                }),
            )
            .route(
                "/api/batterygridchargelimit/{cost}",
                post(
                    |State(st): State<MockState>,
                     headers: HeaderMap,
                     Path(cost): Path<String>| async move {
                        if let Err(code) = check_auth(&headers, &st) {
                            return (code, Json(json!({ "error": "unauthorized" })));
                        }
                        st.calls
                            .lock()
                            .unwrap()
                            .push(format!("POST /api/batterygridchargelimit/{cost}"));
                        (StatusCode::OK, Json(json!({ "result": cost })))
                    },
                ),
            )
            .route(
                "/api/batterydischargecontrol/{flag}",
                post(
                    |State(st): State<MockState>,
                     headers: HeaderMap,
                     Path(flag): Path<String>| async move {
                        if let Err(code) = check_auth(&headers, &st) {
                            return (code, Json(json!({ "error": "unauthorized" })));
                        }
                        st.calls
                            .lock()
                            .unwrap()
                            .push(format!("POST /api/batterydischargecontrol/{flag}"));
                        (StatusCode::OK, Json(json!({ "result": flag })))
                    },
                ),
            )
            .with_state(state.clone());
        (serve(checked(OPENAPI, app)).await, state)
    }

    fn build_test_registry(
        base_url: String,
        api_token: Option<String>,
        audit: AuditLogger,
    ) -> (ToolRegistry, EvccClient) {
        build_test_registry_with_read_only(base_url, api_token, audit, false)
    }

    fn build_test_registry_with_read_only(
        base_url: String,
        api_token: Option<String>,
        audit: AuditLogger,
        read_only: bool,
    ) -> (ToolRegistry, EvccClient) {
        let cfg = EvccConfig {
            base_url,
            api_token,
            password: None,
            tls_fingerprint: None,
            timeout_secs: 5,
            read_only,
        };
        let client = EvccClient::new(cfg).unwrap();
        let mut reg = ToolRegistry::new();
        register_tools(&mut reg, client.clone(), audit);
        (reg, client)
    }

    #[test]
    fn validators_enforce_strict_bounds() {
        assert_eq!(validate_loadpoint_id(1).unwrap(), 1);
        assert_eq!(validate_loadpoint_id(32).unwrap(), 32);
        assert!(validate_loadpoint_id(0).is_err());
        assert!(validate_loadpoint_id(33).is_err());

        assert_eq!(validate_soc(0, "soc").unwrap(), 0);
        assert_eq!(validate_soc(100, "soc").unwrap(), 100);
        assert!(validate_soc(-1, "soc").is_err());
        assert!(validate_soc(101, "soc").is_err());

        assert_eq!(validate_current(6.0, "c").unwrap(), 6.0);
        assert_eq!(validate_current(16.5, "c").unwrap(), 16.5);
        assert!(validate_current(5.9, "c").is_err());
        assert!(validate_current(32.1, "c").is_err());
        assert!(validate_current(f64::NAN, "c").is_err());

        assert_eq!(validate_energy_kwh(0.0).unwrap(), 0.0);
        assert_eq!(validate_energy_kwh(500.0).unwrap(), 500.0);
        assert!(validate_energy_kwh(-0.1).is_err());
        assert!(validate_energy_kwh(500.1).is_err());

        assert_eq!(validate_mode("pv").unwrap(), "pv");
        assert!(validate_mode("turbo").is_err());

        assert_eq!(validate_phases(0).unwrap(), 0);
        assert_eq!(validate_phases(3).unwrap(), 3);
        assert!(validate_phases(2).is_err());

        assert_eq!(validate_vehicle_name("vehicle_1").unwrap(), "vehicle_1");
        assert!(validate_vehicle_name("../bad").is_err());
        assert!(validate_vehicle_name("..").is_err());
        assert!(validate_vehicle_name(".").is_err());
        assert!(validate_vehicle_name("foo..bar").is_err());
        assert!(validate_vehicle_name("").is_err());

        assert_eq!(validate_time_hhmm("00:00").unwrap(), "00:00");
        assert_eq!(validate_time_hhmm("07:30").unwrap(), "07:30");
        assert_eq!(validate_time_hhmm("23:59").unwrap(), "23:59");
        assert!(validate_time_hhmm("7:30").is_err());
        assert!(validate_time_hhmm("24:00").is_err());
        assert!(validate_time_hhmm("12:60").is_err());
        assert!(validate_time_hhmm("07:30:00").is_err());

        assert_eq!(validate_timezone("Europe/Berlin").unwrap(), "Europe/Berlin");
        assert_eq!(validate_timezone("UTC").unwrap(), "UTC");
        assert_eq!(validate_timezone("Etc/UTC").unwrap(), "Etc/UTC");
        assert_eq!(
            validate_timezone("America/Argentina/Buenos_Aires").unwrap(),
            "America/Argentina/Buenos_Aires"
        );
        assert!(validate_timezone("").is_err());
        assert!(validate_timezone("../etc/passwd").is_err());
        assert!(validate_timezone("Invalid Zone").is_err());

        let parsed_plans = validate_repeating_plans(&[
            json!({ "weekdays": [2, 1], "time": "07:30", "tz": "Europe/Berlin", "soc": 95, "active": true }),
            json!({ "weekdays": [0, 3, 4, 5, 6], "time": "07:30", "soc": 70 }),
        ])
        .unwrap();
        assert_eq!(parsed_plans.len(), 2);
        assert_eq!(parsed_plans[0].weekdays, vec![1, 2]);
        assert_eq!(parsed_plans[1].tz, "Europe/Berlin");
        assert!(parsed_plans[1].active);
        assert!(validate_repeating_plans(&[]).unwrap().is_empty());

        assert_eq!(
            validate_iso_timestamp("2026-12-22T08:00:00+01:00").unwrap(),
            "2026-12-22T07:00:00Z"
        );
        assert!(validate_iso_timestamp("2026-12-22T08:00:00").is_err());

        assert_eq!(validate_cost(-0.05).unwrap(), -0.05);
        assert!(validate_cost(10.1).is_err());
    }

    #[tokio::test]
    async fn registry_has_exact_21_tools_with_correct_annotations() {
        let (base_url, _) = spawn_mock_evcc(None).await;
        let (reg, _) = build_test_registry(base_url, None, AuditLogger::new(SERVICE_NAME));
        assert_eq!(reg.len(), TOOL_COUNT);
        let defs = reg.list();
        let ro_count = defs
            .iter()
            .filter(|d| d.annotations.read_only_hint && !d.annotations.destructive_hint)
            .count();
        let ctrl_count = defs
            .iter()
            .filter(|d| !d.annotations.read_only_hint && d.annotations.destructive_hint)
            .count();
        assert_eq!(ro_count, 7);
        assert_eq!(ctrl_count, 14);
    }

    #[tokio::test]
    async fn read_only_tools_work_against_mock_evcc() {
        let (base_url, _) = spawn_mock_evcc(Some("example-evcc-token".to_string())).await;
        let (reg, _) = build_test_registry(
            base_url,
            Some("example-evcc-token".to_string()),
            AuditLogger::new(SERVICE_NAME),
        );

        let summary = reg
            .get("get_energy_summary")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert_eq!(summary["pv_power_w"], 4200.0);
        assert_eq!(summary["grid_power_w"], -1500.0);
        assert_eq!(summary["battery"]["soc_pct"], 78);
        assert_eq!(summary["loadpoints"][0]["id"], 1);

        let lps = reg
            .get("list_loadpoints")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert_eq!(lps["count"], 1);

        let vehicles = reg
            .get("list_vehicles")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert_eq!(vehicles["count"], 1);
        assert_eq!(vehicles["vehicles"][0]["name"], "vehicle_1");

        let sessions = reg
            .get("list_sessions")
            .unwrap()
            .call(json!({ "year": 2026, "month": 12, "limit": 1 }))
            .await
            .unwrap();
        assert_eq!(sessions["total"], 2);
        assert_eq!(sessions["returned"], 1);

        assert!(reg
            .get("list_sessions")
            .unwrap()
            .call(json!({ "month": 12 }))
            .await
            .is_err());

        let tariffs = reg
            .get("get_tariffs")
            .unwrap()
            .call(json!({ "tariff_type": "all" }))
            .await
            .unwrap();
        assert_eq!(tariffs["grid"]["available"], true);
        assert_eq!(tariffs["co2"]["available"], false);

        let bat = reg
            .get("get_battery_settings")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert_eq!(bat["configured"], true);
        assert_eq!(bat["residual_power_w"], 100);
    }

    async fn read_only_summary(state: Value) -> Value {
        let (base_url, mock) = spawn_mock_evcc_with_state(None, state).await;
        let (reg, _) = build_test_registry_with_read_only(
            base_url,
            None,
            AuditLogger::new(SERVICE_NAME),
            true,
        );
        let summary = reg
            .get("get_energy_summary")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert_eq!(mock.calls.lock().unwrap().as_slice(), ["GET /api/state"]);
        summary
    }

    #[tokio::test]
    async fn energy_summary_projects_autarky_ratios_and_effective_plan_soc() {
        let mut state = sample_evcc_state();
        state["version"] = json!("0.321.1");
        state.as_object_mut().unwrap().remove("greenShareHome");
        state
            .as_object_mut()
            .unwrap()
            .remove("greenShareLoadpoints");
        state["autarkyHome"] = json!(0.75);
        state["autarkyLoadpoints"] = json!(0.25);
        state["loadpoints"][0]["effectiveLimitSoc"] = json!(80);
        state["loadpoints"][0]["effectivePlanSoc"] = json!(90);
        state["loadpoints"][0]["planSoc"] = json!(70);

        let summary = read_only_summary(state).await;

        assert_eq!(summary["autarky_home_ratio"], 0.75);
        assert_eq!(summary["autarky_loadpoints_ratio"], 0.25);
        assert_eq!(summary["loadpoints"][0]["effective_plan_soc_pct"], 90);
        assert_eq!(summary["loadpoints"][0]["effective_limit_soc_pct"], 80);
        assert_eq!(summary["loadpoints"][0]["plan_soc_pct"], 70);
        assert_eq!(summary["green_share_home_pct"], Value::Null);
        assert_eq!(summary["green_share_loadpoints_pct"], Value::Null);
    }

    #[tokio::test]
    async fn energy_summary_does_not_substitute_legacy_green_share_for_autarky() {
        let mut state = sample_evcc_state();
        state["version"] = json!("0.320.0");
        state["greenShareHome"] = json!(0.4);
        state["greenShareLoadpoints"] = json!(0.3);
        state["loadpoints"][0]["effectiveLimitSoc"] = json!(80);
        state["loadpoints"][0]["effectivePlanSoc"] = json!(85);
        state["loadpoints"][0]["planSoc"] = json!(70);

        let summary = read_only_summary(state).await;

        assert_eq!(summary["autarky_home_ratio"], Value::Null);
        assert_eq!(summary["autarky_loadpoints_ratio"], Value::Null);
        assert_eq!(summary["green_share_home_pct"], 0.4);
        assert_eq!(summary["green_share_loadpoints_pct"], 0.3);
        assert_eq!(summary["loadpoints"][0]["effective_plan_soc_pct"], 85);
        assert_eq!(summary["loadpoints"][0]["effective_limit_soc_pct"], 80);
        assert_eq!(summary["loadpoints"][0]["plan_soc_pct"], 70);
    }

    async fn assert_new_summary_metrics(
        home: Option<Value>,
        loadpoints: Option<Value>,
        plan_soc: Option<Value>,
        expected: [Value; 3],
    ) {
        let mut state = sample_evcc_state();
        state["version"] = json!("0.321.1");
        state["loadpoints"][0]["planSoc"] = json!(70);
        if let Some(value) = home {
            state["autarkyHome"] = value;
        }
        if let Some(value) = loadpoints {
            state["autarkyLoadpoints"] = value;
        }
        if let Some(value) = plan_soc {
            state["loadpoints"][0]["effectivePlanSoc"] = value;
        }

        let summary = read_only_summary(state).await;
        let [expected_home, expected_loadpoints, expected_plan_soc] = expected;

        assert_eq!(summary["autarky_home_ratio"], expected_home);
        assert_eq!(summary["autarky_loadpoints_ratio"], expected_loadpoints);
        assert_eq!(
            summary["loadpoints"][0]["effective_plan_soc_pct"],
            expected_plan_soc
        );
        assert_eq!(summary["green_share_home_pct"], 100.0);
        assert_eq!(summary["green_share_loadpoints_pct"], 85.0);
        assert_eq!(summary["loadpoints"][0]["effective_limit_soc_pct"], 80);
        assert_eq!(summary["loadpoints"][0]["plan_soc_pct"], 70);
    }

    #[tokio::test]
    async fn energy_summary_rejects_invalid_new_metric_types() {
        let cases = [
            (
                Some(json!("0.5")),
                Some(json!(true)),
                Some(json!("90")),
                [Value::Null, Value::Null, Value::Null],
            ),
            (
                Some(json!([0.5])),
                Some(json!({ "value": 0.5 })),
                Some(json!([90])),
                [Value::Null, Value::Null, Value::Null],
            ),
        ];

        for (home, loadpoints, plan_soc, expected) in cases {
            assert_new_summary_metrics(home, loadpoints, plan_soc, expected).await;
        }
    }

    #[tokio::test]
    async fn energy_summary_validates_new_metric_boundaries_and_unavailable() {
        let cases = [
            (None, None, None, [Value::Null, Value::Null, Value::Null]),
            (
                Some(Value::Null),
                Some(Value::Null),
                Some(Value::Null),
                [Value::Null, Value::Null, Value::Null],
            ),
            (
                Some(json!(0)),
                Some(json!(0)),
                Some(json!(0)),
                [json!(0), json!(0), json!(0)],
            ),
            (
                Some(json!(1.0)),
                Some(json!(1)),
                Some(json!(100)),
                [json!(1.0), json!(1), json!(100)],
            ),
            (
                Some(Value::Null),
                Some(json!(0.5)),
                Some(json!(90.5)),
                [Value::Null, json!(0.5), json!(90.5)],
            ),
            (
                Some(json!(-0.01)),
                Some(json!(-0.01)),
                Some(json!(-0.01)),
                [Value::Null, Value::Null, Value::Null],
            ),
            (
                Some(json!(1.01)),
                Some(json!(1.5)),
                Some(json!(100.01)),
                [Value::Null, Value::Null, Value::Null],
            ),
        ];

        for (home, loadpoints, plan_soc, expected) in cases {
            assert_new_summary_metrics(home, loadpoints, plan_soc, expected).await;
        }
    }

    #[tokio::test]
    async fn energy_summary_zero_goal_with_no_active_plan_is_not_readiness() {
        let mut state = sample_evcc_state();
        state["version"] = json!("0.321.1");
        state["loadpoints"][0]["effectivePlanId"] = json!(0);
        state["loadpoints"][0]["effectivePlanSoc"] = json!(0);
        state["loadpoints"][0]["vehicleSoc"] = json!(64);
        state["loadpoints"][0]["planActive"] = json!(false);
        state["loadpoints"][0]["effectiveLimitSoc"] = json!(80);
        state["loadpoints"][0]["planSoc"] = json!(70);

        let summary = read_only_summary(state).await;
        let loadpoint = &summary["loadpoints"][0];

        assert_eq!(loadpoint["effective_plan_soc_pct"], 0);
        assert_eq!(loadpoint["vehicle_soc_pct"], 64);
        assert_eq!(loadpoint["effective_limit_soc_pct"], 80);
        assert_eq!(loadpoint["plan_soc_pct"], 70);
        assert_eq!(loadpoint["plan_active"], false);
    }

    #[tokio::test]
    async fn control_tools_validate_execute_and_emit_audit_logs() {
        let (base_url, mock) = spawn_mock_evcc(None).await;
        // Private, per-crate directory under the build tree (never the shared system temp dir).
        let audit_dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-audit");
        std::fs::create_dir_all(&audit_dir).unwrap();
        let audit_path = audit_dir.join(format!("evcc-mcp-audit-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&audit_path);
        let audit = AuditLogger::with_file(SERVICE_NAME, audit_path.clone());
        let (reg, _) = build_test_registry(base_url, None, audit);

        reg.get("set_loadpoint_mode")
            .unwrap()
            .call(json!({ "loadpoint_id": 1, "mode": "minpv" }))
            .await
            .unwrap();
        reg.get("set_loadpoint_limit_soc")
            .unwrap()
            .call(json!({ "loadpoint_id": 1, "soc": 85 }))
            .await
            .unwrap();
        reg.get("set_loadpoint_limit_energy")
            .unwrap()
            .call(json!({ "loadpoint_id": 1, "energy_kwh": 22.5 }))
            .await
            .unwrap();
        reg.get("set_loadpoint_min_current")
            .unwrap()
            .call(json!({ "loadpoint_id": 1, "current_a": 6 }))
            .await
            .unwrap();
        reg.get("set_loadpoint_max_current")
            .unwrap()
            .call(json!({ "loadpoint_id": 1, "current_a": 16 }))
            .await
            .unwrap();
        reg.get("set_loadpoint_phases")
            .unwrap()
            .call(json!({ "loadpoint_id": 1, "phases": 3 }))
            .await
            .unwrap();
        reg.get("set_loadpoint_vehicle")
            .unwrap()
            .call(json!({ "loadpoint_id": 1, "vehicle_name": "vehicle_1" }))
            .await
            .unwrap();
        reg.get("set_loadpoint_vehicle")
            .unwrap()
            .call(json!({ "loadpoint_id": 1, "vehicle_name": null }))
            .await
            .unwrap();
        reg.get("set_vehicle_plan")
            .unwrap()
            .call(json!({
                "vehicle_name": "vehicle_1",
                "target_soc": 90,
                "target_time": "2026-12-22T07:00:00Z"
            }))
            .await
            .unwrap();
        reg.get("delete_vehicle_plan")
            .unwrap()
            .call(json!({ "vehicle_name": "vehicle_1" }))
            .await
            .unwrap();
        reg.get("set_battery_priority_soc")
            .unwrap()
            .call(json!({ "soc": 55 }))
            .await
            .unwrap();
        reg.get("set_battery_buffer_soc")
            .unwrap()
            .call(json!({ "soc": 80 }))
            .await
            .unwrap();
        reg.get("set_battery_grid_charge_limit")
            .unwrap()
            .call(json!({ "cost": 0.12 }))
            .await
            .unwrap();
        reg.get("set_battery_grid_charge_limit")
            .unwrap()
            .call(json!({ "cost": null }))
            .await
            .unwrap();
        reg.get("set_battery_discharge_control")
            .unwrap()
            .call(json!({ "enable": true }))
            .await
            .unwrap();

        let mut calls = mock.calls.lock().unwrap().clone();
        calls.retain(|call| !call.starts_with("GET "));
        assert_eq!(calls.len(), 15);
        assert!(calls.contains(&"POST /api/loadpoints/1/mode/minpv".to_string()));
        assert!(calls.contains(&"DELETE /api/loadpoints/1/vehicle".to_string()));
        assert!(calls.contains(&"DELETE /api/batterygridchargelimit".to_string()));
        assert!(calls.contains(&"POST /api/batterydischargecontrol/true".to_string()));

        let audit_contents = std::fs::read_to_string(&audit_path).unwrap();
        let audit_lines: Vec<&str> = audit_contents.lines().filter(is_result).collect();
        assert_eq!(audit_lines.len(), 15);
        for line in audit_lines {
            let parsed: Value = serde_json::from_str(line).unwrap();
            assert_eq!(parsed["service"], SERVICE_NAME);
            assert_eq!(parsed["outcome"], "ok");
            if parsed["tool"] == "set_battery_grid_charge_limit" {
                assert_eq!(parsed["details"]["old"], 0.15);
            }
        }
        let _ = std::fs::remove_file(&audit_path);
    }

    /// The `intent` lines belong to one table for all servers.
    fn is_result(line: &&str) -> bool {
        !line.contains("\"phase\":\"intent\"")
    }

    #[tokio::test]
    async fn a_login_without_an_answer_means_that_nothing_was_sent() {
        let (nobody, ..) = mcp_core::test_support::spawn_counting_tcp_upstream().await;
        let evcc = MarkedUpstream::spawn_checked(marked_answer, &[], OPENAPI, json!({})).await;
        let [good, sent] = [evcc.base, nobody].map(|base_url| {
            let config = EvccConfig {
                base_url,
                api_token: None,
                password: Some("example-password".to_string()),
                tls_fingerprint: None,
                timeout_secs: 5,
                read_only: false,
            };
            EvccClient::new(config).unwrap()
        });
        assert!(good.state().await.is_ok());
        let sent = sent.request(reqwest::Method::POST, "/api/prioritysoc/50", &[], false);
        let error = sent.await.unwrap_err();
        assert!(matches!(error, mcp_core::error::McpError::NotSent(_)));
        assert!(!error.to_string().contains("may have been made"));
    }

    #[tokio::test]
    async fn healthz_reports_upstream_status_and_tool_count() {
        let (base_url, _) = spawn_mock_evcc(None).await;
        let (reg, client) = build_test_registry(base_url, None, AuditLogger::new(SERVICE_NAME));
        let cfg = ServerConfig::with_defaults(
            SERVICE_NAME,
            SERVICE_VERSION,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8767),
            "example-mcp-token-123456",
        );
        let app = build_router(cfg, reg, Arc::new(EvccHealthProbe::new(client)));

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .header(header::HOST, "127.0.0.1:8767")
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
        assert_eq!(body["upstream_configured"], true);
        assert_eq!(body["upstream_ok"], true);
    }

    #[tokio::test]
    async fn mcp_endpoint_enforces_bearer_auth_and_dispatches_tools_list() {
        let (base_url, _) = spawn_mock_evcc(None).await;
        let (reg, client) = build_test_registry(base_url, None, AuditLogger::new(SERVICE_NAME));
        let cfg = ServerConfig::with_defaults(
            SERVICE_NAME,
            SERVICE_VERSION,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8767),
            "example-mcp-token-123456",
        );
        let app = build_router(cfg, reg, Arc::new(EvccHealthProbe::new(client)));

        // Missing Bearer -> 401
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header(header::HOST, "127.0.0.1:8767")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // Disallowed Host -> 403
        let bad_host = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header(header::HOST, "evil.example.net")
                    .header(header::AUTHORIZATION, "Bearer example-mcp-token-123456")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_host.status(), StatusCode::FORBIDDEN);

        // Valid Bearer + Host -> 200 with 20 tools
        let ok = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header(header::HOST, "127.0.0.1:8767")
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
    async fn control_tools_reject_out_of_bounds_inputs_without_calling_upstream() {
        let (base_url, mock) = spawn_mock_evcc(None).await;
        let (reg, _) = build_test_registry(base_url, None, AuditLogger::new(SERVICE_NAME));

        assert!(reg
            .get("set_loadpoint_mode")
            .unwrap()
            .call(json!({ "loadpoint_id": 0, "mode": "pv" }))
            .await
            .is_err());
        assert!(reg
            .get("set_loadpoint_mode")
            .unwrap()
            .call(json!({ "loadpoint_id": 1, "mode": "invalid" }))
            .await
            .is_err());
        assert!(reg
            .get("set_loadpoint_limit_soc")
            .unwrap()
            .call(json!({ "loadpoint_id": 1, "soc": 105 }))
            .await
            .is_err());
        assert!(reg
            .get("set_loadpoint_min_current")
            .unwrap()
            .call(json!({ "loadpoint_id": 1, "current_a": 4.0 }))
            .await
            .is_err());
        assert!(reg
            .get("set_loadpoint_phases")
            .unwrap()
            .call(json!({ "loadpoint_id": 1, "phases": 2 }))
            .await
            .is_err());
        assert!(reg
            .get("set_vehicle_plan")
            .unwrap()
            .call(json!({
                "vehicle_name": "../escape",
                "target_soc": 80,
                "target_time": "2026-12-22T07:00:00Z"
            }))
            .await
            .is_err());
        assert!(reg
            .get("set_battery_grid_charge_limit")
            .unwrap()
            .call(json!({ "cost": 99.0 }))
            .await
            .is_err());
        assert!(mock.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn set_vehicle_repeating_plans_sets_weekly_schedule_and_clears_with_empty_array() {
        let (base_url, mock) = spawn_mock_evcc(None).await;
        let audit_dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-audit");
        std::fs::create_dir_all(&audit_dir).unwrap();
        let audit_path = audit_dir.join(format!(
            "evcc-mcp-repeating-plans-audit-{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&audit_path);
        let audit = AuditLogger::with_file(SERVICE_NAME, audit_path.clone());
        let (reg, _) = build_test_registry(base_url, None, audit);

        // Mon/Tue 95% + Wed-Sun 70% at 07:30 Europe/Berlin
        let set_resp = reg
            .get("set_vehicle_repeating_plans")
            .unwrap()
            .call(json!({
                "vehicle_name": "prius_phev",
                "plans": [
                    {
                        "weekdays": [1, 2],
                        "time": "07:30",
                        "tz": "Europe/Berlin",
                        "soc": 95,
                        "active": true
                    },
                    {
                        "weekdays": [3, 4, 5, 6, 0],
                        "time": "07:30",
                        "soc": 70
                    }
                ]
            }))
            .await
            .unwrap();

        assert_eq!(set_resp["status"], "ok");
        assert_eq!(set_resp["tool"], "set_vehicle_repeating_plans");
        assert_eq!(set_resp["result"]["result"].as_array().unwrap().len(), 2);
        assert_eq!(set_resp["result"]["result"][0]["weekdays"], json!([1, 2]));
        assert_eq!(set_resp["result"]["result"][0]["soc"], 95);
        assert_eq!(
            set_resp["result"]["result"][1]["weekdays"],
            json!([0, 3, 4, 5, 6])
        );
        assert_eq!(set_resp["result"]["result"][1]["tz"], "Europe/Berlin");
        assert_eq!(set_resp["result"]["result"][1]["active"], true);
        assert_eq!(set_resp["result"]["result"][1]["soc"], 70);

        // Clear all repeating plans with []
        let clear_resp = reg
            .get("set_vehicle_repeating_plans")
            .unwrap()
            .call(json!({
                "vehicle_name": "prius_phev",
                "plans": []
            }))
            .await
            .unwrap();
        assert_eq!(clear_resp["status"], "ok");
        assert_eq!(clear_resp["result"]["result"], json!([]));

        let mut calls = mock.calls.lock().unwrap().clone();
        calls.retain(|call| !call.starts_with("GET "));
        assert_eq!(
            calls,
            vec![
                "POST /api/vehicles/prius_phev/plan/repeating",
                "POST /api/vehicles/prius_phev/plan/repeating"
            ]
        );

        let bodies = mock.repeating_plans_bodies.lock().unwrap().clone();
        assert_eq!(bodies.len(), 2);
        assert_eq!(bodies[0].0, "prius_phev");
        assert_eq!(bodies[0].1.as_array().unwrap().len(), 2);
        assert_eq!(bodies[1].0, "prius_phev");
        assert_eq!(bodies[1].1, json!([]));

        let audit_contents = std::fs::read_to_string(&audit_path).unwrap();
        let audit_lines: Vec<&str> = audit_contents.lines().filter(is_result).collect();
        assert_eq!(audit_lines.len(), 2);
        for line in audit_lines {
            let parsed: Value = serde_json::from_str(line).unwrap();
            assert_eq!(parsed["service"], SERVICE_NAME);
            assert_eq!(parsed["tool"], "set_vehicle_repeating_plans");
            assert_eq!(parsed["target"], "vehicle:prius_phev");
            assert_eq!(parsed["outcome"], "ok");
        }
        let _ = std::fs::remove_file(&audit_path);
    }

    #[tokio::test]
    async fn set_vehicle_repeating_plans_rejects_invalid_inputs_without_calling_upstream() {
        let (base_url, mock) = spawn_mock_evcc(None).await;
        let (reg, _) = build_test_registry(base_url, None, AuditLogger::new(SERVICE_NAME));
        let tool = reg.get("set_vehicle_repeating_plans").unwrap();

        let invalid_cases = vec![
            // Invalid vehicle name / traversal
            json!({ "vehicle_name": "../escape", "plans": [] }),
            json!({ "vehicle_name": "..", "plans": [] }),
            json!({ "vehicle_name": "", "plans": [] }),
            // Empty weekdays
            json!({ "vehicle_name": "prius_phev", "plans": [{ "weekdays": [], "time": "07:30", "soc": 80 }] }),
            // Duplicate weekday
            json!({ "vehicle_name": "prius_phev", "plans": [{ "weekdays": [1, 1], "time": "07:30", "soc": 80 }] }),
            // Out-of-range weekday
            json!({ "vehicle_name": "prius_phev", "plans": [{ "weekdays": [7], "time": "07:30", "soc": 80 }] }),
            json!({ "vehicle_name": "prius_phev", "plans": [{ "weekdays": [-1], "time": "07:30", "soc": 80 }] }),
            // Invalid time format
            json!({ "vehicle_name": "prius_phev", "plans": [{ "weekdays": [1], "time": "7:30", "soc": 80 }] }),
            json!({ "vehicle_name": "prius_phev", "plans": [{ "weekdays": [1], "time": "24:00", "soc": 80 }] }),
            json!({ "vehicle_name": "prius_phev", "plans": [{ "weekdays": [1], "time": "12:60", "soc": 80 }] }),
            // Invalid timezone
            json!({ "vehicle_name": "prius_phev", "plans": [{ "weekdays": [1], "time": "07:30", "tz": "", "soc": 80 }] }),
            json!({ "vehicle_name": "prius_phev", "plans": [{ "weekdays": [1], "time": "07:30", "tz": "../etc/passwd", "soc": 80 }] }),
            // Invalid SoC
            json!({ "vehicle_name": "prius_phev", "plans": [{ "weekdays": [1], "time": "07:30", "soc": -1 }] }),
            json!({ "vehicle_name": "prius_phev", "plans": [{ "weekdays": [1], "time": "07:30", "soc": 101 }] }),
            // Non-boolean active
            json!({ "vehicle_name": "prius_phev", "plans": [{ "weekdays": [1], "time": "07:30", "soc": 80, "active": "yes" }] }),
            // Unknown field
            json!({ "vehicle_name": "prius_phev", "plans": [{ "weekdays": [1], "time": "07:30", "soc": 80, "extra": 1 }] }),
        ];

        for case in invalid_cases {
            assert!(
                tool.call(case.clone()).await.is_err(),
                "expected validation error for case: {case}"
            );
        }
        assert!(mock.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn read_only_mode_blocks_write_tools_and_audits_denial() {
        let (base_url, mock) = spawn_mock_evcc(None).await;
        let audit_dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-audit");
        std::fs::create_dir_all(&audit_dir).unwrap();
        let audit_path = audit_dir.join(format!(
            "evcc-mcp-readonly-audit-{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&audit_path);
        let audit = AuditLogger::with_file(SERVICE_NAME, audit_path.clone());
        let (reg, _) = build_test_registry_with_read_only(base_url, None, audit, true);

        // Read-only tool still works
        let summary = reg
            .get("get_energy_summary")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert_eq!(summary["pv_power_w"], 4200.0);

        // Write tools are rejected with Forbidden
        let err = reg
            .get("set_vehicle_repeating_plans")
            .unwrap()
            .call(json!({
                "vehicle_name": "prius_phev",
                "plans": [{ "weekdays": [1, 2], "time": "07:30", "soc": 95 }]
            }))
            .await
            .unwrap_err();
        assert!(matches!(err, mcp_core::error::McpError::Forbidden(_)));

        let err2 = reg
            .get("set_loadpoint_mode")
            .unwrap()
            .call(json!({ "loadpoint_id": 1, "mode": "pv" }))
            .await
            .unwrap_err();
        assert!(matches!(err2, mcp_core::error::McpError::Forbidden(_)));

        // Only GET /api/state should have reached upstream
        let calls = mock.calls.lock().unwrap().clone();
        assert_eq!(calls, vec!["GET /api/state"]);

        let audit_contents = std::fs::read_to_string(&audit_path).unwrap();
        let audit_lines: Vec<&str> = audit_contents.lines().collect();
        assert_eq!(audit_lines.len(), 2);
        for line in audit_lines {
            let parsed: Value = serde_json::from_str(line).unwrap();
            assert_eq!(parsed["outcome"], "denied");
        }
        let _ = std::fs::remove_file(&audit_path);
    }

    #[tokio::test]
    async fn all_tools_reject_unknown_field_with_zero_upstream_calls() {
        let (base, _port, hits) = mcp_core::test_support::spawn_counting_tcp_upstream().await;
        let (reg, _client) = build_test_registry(base, None, AuditLogger::new(SERVICE_NAME));
        mcp_core::test_support::assert_all_tools_enforce_schema(SERVICE_NAME, &reg, &hits).await;
    }

    /// Packed into `result`, as older versions do. The other tests use the form without it.
    fn marked_answer(path: &str) -> Value {
        if path.ends_with("/sessions") {
            return json!({ "result": [{
                "id": 1, "vehicle": "vehicle_1", "identifier": MARKER,
                "chargedEnergy": 12.4, "co2PerKWh": 40, "socStart": 20, "socEnd": 80, "meterStop": 900.5
            }] });
        }
        if path.contains("/tariff/") {
            return json!({ "result": { "rates": [{ "start": "2026-12-22T00:00:00Z", "value": 0.25 }] } });
        }
        let mut state = sample_evcc_state();
        state["grid"] = json!({ "power": -1500, "energy": 7.5 });
        state["pv"] = json!([{ "title": "Roof", "power": 4200 }]);
        state["battery"]["devices"] = json!([{ "title": "Cellar", "soc": 78 }]);
        state["batteryGridDischarge"] = json!(false);
        state["statistics"] = json!({ "30d": { "solarPercentage": 81.5 } });
        state["forecast"] = json!({ "solar": { "tomorrow": { "energy": 9100 } } });
        state["circuits"] = json!({ "main": { "power": 700, "maxPower": 11000 } });
        state["mqtt"] = json!({ "user": MARKER });
        state["sponsor"] = json!({ "name": MARKER });
        state["vehicles"]["vehicle_1"]["plan"] =
            json!({ "soc": 90, "time": "2026-12-22T06:00:00Z" });
        let loadpoint = &mut state["loadpoints"][0];
        loadpoint["vehicleIdentity"] = json!(MARKER);
        loadpoint["minSoc"] = json!(20);
        loadpoint["effectivePlanTime"] = json!("2026-12-22T06:00:00Z");
        loadpoint["chargeRemainingDuration"] = json!(3600);
        loadpoint["sessionPrice"] = json!(1.2);
        json!({ "result": state })
    }

    #[tokio::test]
    async fn a_web_page_is_an_error() {
        let upstream = MarkedUpstream::spawn(|_| json!("<!doctype html>"), &[]).await;
        let audit = AuditLogger::new(SERVICE_NAME);
        let (reg, _) = build_test_registry(upstream.base.clone(), None, audit);
        let state = reg.get("get_energy_summary").unwrap().call(json!({})).await;
        assert!(state.unwrap_err().to_string().contains("web page"));
    }

    #[tokio::test]
    async fn read_tools_show_their_fields_and_no_secret() {
        let upstream = MarkedUpstream::spawn_checked(marked_answer, &[], OPENAPI, json!({})).await;
        let (reg, _) =
            build_test_registry(upstream.base.clone(), None, AuditLogger::new(SERVICE_NAME));
        assert_answers(
            &reg,
            &upstream,
            &[
                ("get_state", json!({}), Some("/result")),
                ("get_energy_summary", json!({}), None),
                ("list_loadpoints", json!({}), Some("/result/loadpoints")),
                (
                    "list_vehicles",
                    json!({}),
                    Some("/result/vehicles/vehicle_1"),
                ),
                ("list_sessions", json!({}), Some("/result")),
                ("list_sessions", json!({ "year": 2026 }), Some("/result")),
                (
                    "get_tariffs",
                    json!({ "tariff_type": "all" }),
                    Some("/result"),
                ),
                ("get_battery_settings", json!({}), None),
            ],
        )
        .await;
    }

    #[tokio::test]
    async fn a_broken_answer_is_an_error_and_no_write_follows() {
        let upstream = BrokenUpstream::spawn().await;
        let (reg, client) =
            build_test_registry(upstream.base.clone(), None, AuditLogger::new(SERVICE_NAME));
        // evcc itself says OK there, as plain text.
        assert_health(&EvccHealthProbe::new(client), &upstream, &["", "OK\n"]).await;
        let plan = json!({ "vehicle_name": "car1", "target_soc": 80, "target_time": "2030-01-01T07:00:00Z" });
        assert_broken_answers(&reg, &upstream, &[("set_vehicle_plan", plan)]).await;
    }
}
