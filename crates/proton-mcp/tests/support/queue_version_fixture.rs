use super::*;
use std::path::{Path, PathBuf};

fn fixture_dir() -> PathBuf {
    std::env::var_os("PROTON_QUEUE_FIXTURE_DIR")
        .map(PathBuf::from)
        .expect("fixture directory")
}

async fn fixture_house(name: &str, dir: &Path) -> House {
    let mut house = House::new(name).await;
    house.dir = dir.to_path_buf();
    std::fs::create_dir_all(dir).unwrap();
    house.start();
    house
}

fn write_metadata(house: &House, dir: &Path) {
    let queue: Value = serde_json::from_slice(&std::fs::read(house.file()).unwrap()).unwrap();
    let mut states = serde_json::Map::new();
    for entry in queue[1].as_array().unwrap() {
        let state = entry["state"].as_str().unwrap();
        if ["Waiting", "Sent", "NotCertain"].contains(&state) {
            states.insert(
                state.to_string(),
                json!({
                    "id": entry["id"].clone(),
                    "first": entry["first"].clone(),
                    "second": entry["second"].clone(),
                }),
            );
        }
    }
    std::fs::write(
        dir.join("fixture.json"),
        serde_json::to_vec(&Value::Object(states)).unwrap(),
    )
    .unwrap();
}

async fn write_fixture(dir: &Path) {
    let house = fixture_house("write", dir).await;
    house.request(short_mail()).await.unwrap();
    let sent = house.request(short_mail()).await.unwrap();
    assert_eq!(title(&house.send(&sent).await), "Sent");
    house.says(".", LOST);
    let uncertain = house.request(short_mail()).await.unwrap();
    assert_eq!(title(&house.send(&uncertain).await), "Not certain");
    assert_eq!(house.mails(), 1);
    write_metadata(&house, dir);
}

async fn read_fixture(dir: &Path) {
    let metadata: Value =
        serde_json::from_slice(&std::fs::read(dir.join("fixture.json")).unwrap()).unwrap();
    let house = fixture_house("read", dir).await;
    assert_eq!(house.mails(), 0);
    for (state, expected) in [
        ("Waiting", "Send this mail?"),
        ("Sent", "Sent"),
        ("NotCertain", "Not certain"),
    ] {
        let id = metadata[state]["id"].as_str().unwrap();
        let html = house.see(&format!("/approve/{id}")).await;
        assert_eq!(title(&html), expected, "{state}");
    }
    assert_eq!(house.mails(), 0);

    let waiting = metadata["Waiting"]["id"].as_str().unwrap();
    let other = house.access.login(json!({ "email": "other@example.com" }));
    let (status, _, _) = house
        .http(
            "GET",
            &format!("/approve/{waiting}"),
            &[("host", PAGE), (LOGIN, &other)],
            "",
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    for state in ["Sent", "NotCertain"] {
        let entry = &metadata[state];
        let page = format!("/approve/{}", entry["id"].as_str().unwrap());
        house
            .press(&page, "confirm", entry["second"].as_str().unwrap())
            .await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(house.mails(), 0);
}

#[tokio::test]
async fn queue_version_fixture_role() {
    let dir = fixture_dir();
    match std::env::var("PROTON_QUEUE_FIXTURE_ROLE")
        .expect("fixture role")
        .as_str()
    {
        "write" => write_fixture(&dir).await,
        "read" => read_fixture(&dir).await,
        role => panic!("unknown fixture role {role}"),
    }
}
