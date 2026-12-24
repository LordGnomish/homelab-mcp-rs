/// A list that nobody can read is not the same as no list. The program starts with `from_env`.
#[cfg(unix)]
#[test]
fn the_list_of_protected_servers_counts_or_stops_the_start() {
    use std::os::unix::ffi::OsStrExt;
    let start = |list: &[u8]| {
        let list = std::ffi::OsStr::from_bytes(list);
        std::env::set_var("HETZNER_PROTECTED_SERVERS", list);
        hetzner_mcp::client::HetznerClient::from_env()
    };
    let client = start(b"202, Hel1, db.example.com").unwrap();
    assert!(client.is_server_protected(202, "edge-01"));
    assert!(client.is_server_protected(101, "HEL1"));
    assert!(client.is_server_protected(101, "db.example.com"));
    assert!(!client.is_server_protected(101, "edge-01"));
    for list in [&b"202;Hel1"[..], b"202,k\xfcche"] {
        let error = start(list).err().expect("the program must not start");
        assert!(error.to_string().contains("HETZNER_PROTECTED_SERVERS"));
    }
}
