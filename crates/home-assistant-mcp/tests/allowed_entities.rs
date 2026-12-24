/// A list that nobody can read is not the same as no list. The real program reads the setting.
#[cfg(unix)]
#[tokio::test]
async fn a_list_that_is_not_text_stops_the_start() {
    use std::os::unix::ffi::OsStrExt;
    let list = std::ffi::OsStr::from_bytes(b"light.hall,light.k\xfcche");
    let run = tokio::process::Command::new(env!("CARGO_BIN_EXE_home-assistant-mcp"))
        .env("HOME_ASSISTANT_TOKEN", "example-token")
        .env("MCP_BEARER_TOKEN", "example-token")
        .env("MCP_PORT", "0")
        .env("HOME_ASSISTANT_ALLOWED_ENTITIES", list)
        .kill_on_drop(true)
        .output();
    let run = tokio::time::timeout(std::time::Duration::from_secs(30), run).await;
    let run = run.expect("the program must not start").unwrap();
    assert!(!run.status.success());
    let said = [run.stdout, run.stderr].concat();
    assert!(String::from_utf8_lossy(&said).contains("HOME_ASSISTANT_ALLOWED_ENTITIES"));
}
