#[tokio::test]
async fn the_program_obeys_the_write_switch() {
    mcp_core::test_support::assert_program_obeys_write_switch(
        env!("CARGO_BIN_EXE_immich-mcp"),
        &[
            ("IMMICH_BASE_URL", "http://192.0.2.30:2283"),
            ("IMMICH_API_KEY", "example-immich-key"),
        ],
        Some("create_album"),
    )
    .await;
}
