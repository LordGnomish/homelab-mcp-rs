#[tokio::test]
async fn the_program_obeys_the_write_switch() {
    mcp_core::test_support::assert_program_obeys_write_switch(
        env!("CARGO_BIN_EXE_immich-mcp"),
        &[
            // The start asks Immich for its version. Here nobody listens, so it does not wait.
            ("IMMICH_BASE_URL", "http://127.0.0.1:1"),
            ("IMMICH_API_KEY", "example-immich-key"),
        ],
        Some("create_album"),
    )
    .await;
}
