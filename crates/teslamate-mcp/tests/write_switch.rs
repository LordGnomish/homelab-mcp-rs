#[tokio::test]
async fn the_program_obeys_the_write_switch() {
    mcp_core::test_support::assert_program_obeys_write_switch(
        env!("CARGO_BIN_EXE_teslamate-mcp"),
        &[(
            "TESLAMATE_DATABASE_URL",
            "postgres://teslamate_ro:example@127.0.0.1:5432/teslamate",
        )],
        None,
    )
    .await;
}
