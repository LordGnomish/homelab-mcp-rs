use super::page::show_hidden;
use super::queue::{Queue, StoredMail, MAX_WAITING, STATUS_SENT};
use super::settings::ApprovalSettings;
use crate::security::parse_allowed_hosts;

fn sample_mail() -> StoredMail {
    StoredMail {
        from_name: "Owner".into(),
        from_address: "owner@example.com".into(),
        to: vec![super::Receiver {
            name: "Ada".into(),
            address: "ada@example.com".into(),
        }],
        cc: vec![],
        bcc: vec![],
        subject: "Hello".into(),
        body: "Body".into(),
        attachments: vec![],
        rfc5322: b"From: owner@example.com\r\n".to_vec(),
    }
}

#[test]
fn hidden_gaps_and_invisible_characters_are_marked_in_names_too() {
    let marked = show_hidden("Ada\u{200b}Lovelace");
    assert!(marked.contains("[U+200B]"), "{marked}");
    let gap = show_hidden("a     b");
    assert!(gap.contains("[gap:"), "{gap}");
}

#[test]
fn at_most_ten_wait_and_the_limit_is_checked_first() {
    let dir = std::env::temp_dir().join(format!("approval-queue-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let queue = Queue::open(&dir).unwrap();
    for _ in 0..MAX_WAITING {
        queue.room_for_send().unwrap();
        queue.create(sample_mail()).unwrap();
    }
    assert!(queue.room_for_send().is_err());
    assert!(queue.create(sample_mail()).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_decision_deletes_the_text() {
    let dir = std::env::temp_dir().join(format!("approval-tidy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let queue = Queue::open(&dir).unwrap();
    let item = queue.create(sample_mail()).unwrap();
    queue.begin_confirm(&item.id, &item.csrf_token).unwrap();
    let confirm = queue.get(&item.id).unwrap();
    queue.claim(&item.id, &confirm.confirm_token).unwrap();
    queue.finish(&item.id, STATUS_SENT).unwrap();
    let done = queue.get(&item.id).unwrap();
    assert!(done.mail.is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn incomplete_settings_are_none_and_broken_ones_stop() {
    let hosts = parse_allowed_hosts(None);
    std::env::remove_var("PROTON_APPROVAL_BASE_URL");
    std::env::remove_var("CF_ACCESS_TEAM_DOMAIN");
    std::env::remove_var("CF_ACCESS_AUD");
    std::env::remove_var("PROTON_OWNER_EMAIL");
    std::env::remove_var("PROTON_APPROVAL_DIR");
    assert!(ApprovalSettings::from_env("PROTON", &hosts)
        .unwrap()
        .is_none());

    std::env::set_var("PROTON_APPROVAL_BASE_URL", "https://approve.example.com");
    assert!(ApprovalSettings::from_env("PROTON", &hosts).is_err());
    std::env::remove_var("PROTON_APPROVAL_BASE_URL");
}
