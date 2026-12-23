#[tokio::test]
async fn the_program_obeys_the_write_switch() {
    mcp_core::test_support::assert_program_obeys_write_switch(
        env!("CARGO_BIN_EXE_proton-mcp"),
        &[
            ("PROTON_BRIDGE_USERNAME", "bridge-user@example.com"),
            ("PROTON_BRIDGE_PASSWORD", "example-bridge-password"),
            (
                "PROTON_BRIDGE_CERT_SHA256",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
        ],
        Some("proton_move_messages"),
    )
    .await;
}
