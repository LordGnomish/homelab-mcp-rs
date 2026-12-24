use std::sync::Arc;

use mcp_core::protocol::ToolRegistry;
use mcp_core::server::run_service;

use metrics_mcp::client;
use metrics_mcp::tools;

const SERVICE_NAME: &str = "metrics-mcp";
const DEFAULT_PORT: u16 = 8773;

#[tokio::main]
async fn main() {
    run_service(
        SERVICE_NAME,
        env!("CARGO_PKG_VERSION"),
        DEFAULT_PORT,
        || {
            let client = Arc::new(client::MetricsClient::from_env()?);
            let mut registry = ToolRegistry::new();
            tools::register_all(&mut registry, Arc::clone(&client));
            Ok::<_, mcp_core::error::McpError>((registry, client))
        },
    )
    .await;
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::middleware::from_fn;
    use axum::routing::get;
    use axum::{Json, Router};
    use mcp_core::protocol::ToolRegistry;
    use mcp_core::test_support::{
        assert_answers, assert_broken_answers, assert_health, BrokenUpstream, MarkedUpstream,
        R5_SECRET_MARKER as MARKER, WEB_PAGE,
    };
    use serde_json::{json, Value};

    use metrics_mcp::client::{parse_uptime_kuma_exposition, MetricsClient};
    use metrics_mcp::tools;

    const SAMPLE_KUMA_METRICS: &str = r#"# HELP monitor_status Monitor Status
# TYPE monitor_status gauge
monitor_status{monitor_name="unifi-mcp",monitor_type="json-query",monitor_url="http://127.0.0.1:8765/healthz"} 1
monitor_response_time{monitor_name="unifi-mcp",monitor_type="json-query",monitor_url="http://127.0.0.1:8765/healthz"} 12.5
monitor_status{monitor_name="web-edge",monitor_type="http",monitor_url="https://example.com"} 0
monitor_cert_days_remaining{monitor_name="web-edge",monitor_type="http",monitor_url="https://example.com"} 45
monitor_cert_is_valid{monitor_name="web-edge",monitor_type="http",monitor_url="https://example.com"} 1
"#;

    async fn spawn_mock_metrics() -> String {
        let app = Router::new()
            .route(
                "/api/v1/query",
                get(|| async {
                    Json(json!({ "status": "success", "data": { "resultType": "vector", "result": [{ "metric": { "job": "node" }, "value": [1700000000, "0.42"] }] } }))
                }),
            )
            .route(
                "/api/v1/query_range",
                get(|| async { Json(json!({ "status": "success", "data": { "resultType": "matrix", "result": [] } })) }),
            )
            .route(
                "/api/v1/alerts",
                get(|| async { Json(json!({ "status": "success", "data": { "alerts": [] } })) }),
            )
            .route(
                "/api/v1/targets",
                get(|| async { Json(json!({ "status": "success", "data": { "activeTargets": [] } })) }),
            )
            .route(
                "/api/v1/label/__name__/values",
                get(|| async {
                    Json(json!({ "status": "success", "data": ["node_cpu_seconds_total", "node_memory_MemFree_bytes", "up"] }))
                }),
            )
            .route("/metrics", get(|| async { SAMPLE_KUMA_METRICS }))
            .layer(from_fn(|req, next| async move {
                // Extract of Prometheus v3.17.0 OpenAPI golden file, fetched 2026-12-24.
                // /metrics is the Uptime Kuma exposition, which has no published OpenAPI file.
                mcp_core::test_support::check_published(
                    "prometheus",
                    "/api/v1",
                    &["/metrics"],
                    req,
                    next,
                )
                .await
            }));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[test]
    fn parses_uptime_kuma_exposition_format() {
        let parsed = parse_uptime_kuma_exposition(SAMPLE_KUMA_METRICS);
        assert_eq!(parsed["total"], 2);
        assert_eq!(parsed["summary"]["up"], 1);
        assert_eq!(parsed["summary"]["down"], 1);
    }

    #[tokio::test]
    async fn registers_all_7_read_only_tools_and_validates_queries() {
        let base = spawn_mock_metrics().await;
        let client = Arc::new(MetricsClient::new_for_test(
            Some(base.clone()),
            Some(format!("{base}/metrics")),
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);

        assert_eq!(reg.len(), 7);
        for def in reg.list() {
            assert!(
                def.annotations.read_only_hint,
                "{} must be strictly read-only",
                def.name
            );
            assert!(
                !def.annotations.destructive_hint,
                "{} must never be destructive",
                def.name
            );
        }

        let res = reg
            .get("promql_instant_query")
            .unwrap()
            .call(json!({ "query": "up" }))
            .await
            .unwrap();
        assert_eq!(res["status"], "success");

        let names = reg
            .get("list_metric_names")
            .unwrap()
            .call(json!({ "prefix": "node_" }))
            .await
            .unwrap();
        assert_eq!(names["count"], 2);

        let kuma = reg
            .get("get_uptime_kuma_status")
            .unwrap()
            .call(json!({}))
            .await
            .unwrap();
        assert_eq!(kuma["summary"]["up"], 1);

        // Range query > 1000 points rejected
        assert!(reg
            .get("promql_range_query")
            .unwrap()
            .call(json!({
                "query": "up",
                "start": "1700000000",
                "end": "1700100000",
                "step": "1s"
            }))
            .await
            .is_err());

        // Invalid step rejected
        assert!(reg
            .get("promql_range_query")
            .unwrap()
            .call(json!({
                "query": "up",
                "start": "1700000000",
                "end": "1700001000",
                "step": "bad"
            }))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn all_tools_reject_unknown_field_with_zero_upstream_calls() {
        let (base, _port, hits) = mcp_core::test_support::spawn_counting_tcp_upstream().await;
        let client = Arc::new(MetricsClient::new_for_test(
            Some(base.clone()),
            Some(format!("{base}/metrics")),
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        mcp_core::test_support::assert_all_tools_enforce_schema(crate::SERVICE_NAME, &reg, &hits)
            .await;
    }

    fn marked_answer(path: &str) -> Value {
        let labels = json!({ "job": "node", "key": "jobs" });
        let alert = json!({ "state": "firing", "value": "1e+00", "labels": labels, "annotations": { "summary": "down" } });
        let url = format!("http://me:{MARKER}@192.0.2.1:9100/metrics?token={MARKER}");
        let data = match path.rsplit('/').next().unwrap() {
            "metrics" => {
                return json!(format!(
                    "monitor_status{{monitor_name=\"App\",monitor_url=\"{url}\"}} 1"
                ))
            }
            "values" => json!(["node_cpu_seconds_total", "up"]),
            "alerts" => json!({ "alerts": [alert] }),
            "rules" => json!({ "groups": [{
                "name": "host", "interval": 60,
                "rules": [{ "name": "Down", "query": "up == 0", "health": "err", "lastError": "too many", "alerts": [alert] }]
            }] }),
            "targets" => json!({
                "activeTargets": [
                    { "health": "up", "scrapeUrl": "http://192.0.2.1:9100/metrics?module=http", "labels": labels },
                    { "scrapePool": "node", "scrapeUrl": url, "globalUrl": url, "lastError": format!("Get {url}: refused") }
                ],
                "droppedTargets": [{ "discoveredLabels": { "__address__": "192.0.2.2:9100", "__param_auth": MARKER } }]
            }),
            "query" => json!({ "resultType": "vector", "result": [
                { "metric": labels, "value": [1700000000, "0.42"] },
                { "metric": { "job": "web" }, "histogram": [1700000000, { "count": "3", "buckets": [[0, "1", "2", "3"]] }] }
            ] }),
            "query_range" => json!({ "resultType": "matrix", "result": [
                { "metric": labels, "values": [[1700000000, "1"], [1700000060, "2"]] }
            ] }),
            _ => panic!("no answer for {path}"),
        };
        json!({ "status": "success", "infos": ["metric might not be a counter"], "data": data })
    }

    #[tokio::test]
    async fn read_tools_show_their_fields_and_no_secret() {
        const FREE: &[&str] = &["metric", "labels", "annotations"];
        let upstream = MarkedUpstream::spawn_checked(
            marked_answer,
            FREE,
            "prometheus",
            "/api/v1",
            &["/metrics"],
        )
        .await;
        let client = Arc::new(MetricsClient::new_for_test(
            Some(upstream.base.clone()),
            Some(format!("{}/metrics", upstream.base)),
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        assert_answers(
            &reg,
            &upstream,
            &[
                ("promql_instant_query", json!({ "query": "up" }), Some("")),
                (
                    "promql_range_query",
                    json!({
                        "query": "up",
                        "start": "1700000000",
                        "end": "1700000060",
                        "step": "60s"
                    }),
                    Some(""),
                ),
                ("list_active_alerts", json!({}), Some("")),
                ("list_alert_rules", json!({}), Some("")),
                ("list_targets", json!({}), Some("")),
                ("list_metric_names", json!({}), None),
                ("get_uptime_kuma_status", json!({}), None),
            ],
        )
        .await;
    }

    #[tokio::test]
    async fn uptime_kuma_without_a_monitor_is_an_answer() {
        let explains = |_: &str| json!("# TYPE monitor_status gauge\n");
        let upstream = MarkedUpstream::spawn(explains, &[]).await;
        let client = MetricsClient::new_for_test(None, Some(upstream.base.clone()));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, Arc::new(client));
        let status = reg
            .get("get_uptime_kuma_status")
            .unwrap()
            .call(json!({}))
            .await;
        assert_eq!(status.unwrap()["total"], 0);
    }

    #[tokio::test]
    async fn a_broken_answer_is_an_error_and_no_write_follows() {
        let upstream = BrokenUpstream::spawn().await;
        let prometheus = MetricsClient::new_for_test(Some(upstream.base.clone()), None);
        assert_health(&prometheus, &upstream, &[]).await;
        let uptime_kuma = MetricsClient::new_for_test(None, Some(upstream.base.clone()));
        assert_health(&uptime_kuma, &upstream, &["", "OK\n", WEB_PAGE]).await;
        let client = Arc::new(MetricsClient::new_for_test(
            Some(upstream.base.clone()),
            Some(format!("{}/metrics", upstream.base)),
        ));
        let mut reg = ToolRegistry::new();
        tools::register_all(&mut reg, client);
        let range =
            json!({ "query": "up", "start": "1700000000", "end": "1700003600", "step": "60s" });
        assert_broken_answers(&reg, &upstream, &[("promql_range_query", range)]).await;
    }
}
