#[tokio::test]
async fn the_program_obeys_the_write_switch() {
    mcp_core::test_support::assert_program_obeys_write_switch(
        env!("CARGO_BIN_EXE_nextcloud-mcp"),
        &[
            ("NEXTCLOUD_BASE_URL", "https://cloud.example.com"),
            ("NEXTCLOUD_USERNAME", "alice"),
            ("NEXTCLOUD_APP_PASSWORD", "example-app-password"),
        ],
        Some("delete_share"),
    )
    .await;
}
