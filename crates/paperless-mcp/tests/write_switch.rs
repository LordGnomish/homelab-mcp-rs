#[tokio::test]
async fn the_program_obeys_the_write_switch() {
    mcp_core::test_support::assert_program_obeys_write_switch(
        env!("CARGO_BIN_EXE_paperless-mcp"),
        &[
            ("PAPERLESS_BASE_URL", "http://192.0.2.20:8000"),
            ("PAPERLESS_API_TOKEN", "example-paperless-token"),
        ],
        Some("create_tag"),
    )
    .await;
}
