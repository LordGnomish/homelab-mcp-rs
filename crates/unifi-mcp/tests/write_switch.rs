#[tokio::test]
async fn the_program_obeys_the_write_switch() {
    mcp_core::test_support::assert_program_obeys_write_switch(
        env!("CARGO_BIN_EXE_unifi-mcp"),
        &[],
        Some("delete_firewall_policy"),
    )
    .await;
}
