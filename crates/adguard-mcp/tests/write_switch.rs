use serde_json::json;

const SETTINGS: &[(&str, &str)] = &[
    ("ADGUARD_BASE_URL", "http://192.0.2.53:3000"),
    ("ADGUARD_USERNAME", "example-user"),
    ("ADGUARD_PASSWORD", "example-password"),
];

#[tokio::test]
async fn the_program_obeys_the_write_switch() {
    mcp_core::test_support::assert_program_obeys_write_switch(
        env!("CARGO_BIN_EXE_adguard-mcp"),
        SETTINGS,
        Some("toggle_protection"),
    )
    .await;
}

/// The check is in the core, so one server stands for all.
#[tokio::test]
async fn the_program_reports_an_audit_file_that_it_cannot_write() {
    mcp_core::test_support::assert_program_reports_a_bad_audit_file(
        env!("CARGO_BIN_EXE_adguard-mcp"),
        SETTINGS,
        "add_rewrite",
        json!({ "domain": "nas.example.com", "answer": "192.0.2.5" }),
    )
    .await;
}
