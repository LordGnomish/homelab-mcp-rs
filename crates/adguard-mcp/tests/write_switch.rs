#[tokio::test]
async fn the_program_obeys_the_write_switch() {
    mcp_core::test_support::assert_program_obeys_write_switch(
        env!("CARGO_BIN_EXE_adguard-mcp"),
        &[
            ("ADGUARD_BASE_URL", "http://192.0.2.53:3000"),
            ("ADGUARD_USERNAME", "example-user"),
            ("ADGUARD_PASSWORD", "example-password"),
        ],
        Some("toggle_protection"),
    )
    .await;
}
