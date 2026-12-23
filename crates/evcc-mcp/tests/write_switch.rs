#[tokio::test]
async fn the_program_obeys_the_write_switch() {
    mcp_core::test_support::assert_program_obeys_write_switch(
        env!("CARGO_BIN_EXE_evcc-mcp"),
        &[],
        Some("set_loadpoint_mode"),
    )
    .await;
}
