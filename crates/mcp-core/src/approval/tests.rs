//! Settings, time, disk and marks. Login, page and send together stand in `proton-mcp`.

use std::fs;
use std::path::{Path, PathBuf};

use super::page::plain;
use super::queue::{Mail, Queue, State};
use super::ApprovalSettings;
use crate::audit::AuditLogger;
use crate::error::McpError;
use crate::test_support::empty_dir;

const RIGHT: [(&str, &str); 5] = [
    ("PROTON_APPROVAL_BASE_URL", "https://Approve.example.com/"),
    (
        "CF_ACCESS_TEAM_DOMAIN",
        "https://your-team.cloudflareaccess.com",
    ),
    ("CF_ACCESS_AUD", "example-audience"),
    ("PROTON_OWNER_EMAIL", " Owner@example.com"),
    ("PROTON_APPROVAL_DIR", "/data"),
];

fn with(changes: &[(&str, &str)]) -> Result<Option<ApprovalSettings>, String> {
    let hosts = ["localhost:*", "mcp.example.com", "both.example.com:*"].map(String::from);
    let value = |name: &str| {
        let found = changes.iter().chain(&RIGHT).find(|(n, _)| *n == name);
        found.unwrap().1.to_string()
    };
    ApprovalSettings::read("PROTON", &hosts, value)
}

#[test]
fn all_settings_of_the_page_are_right_or_the_server_does_not_start() {
    let right = with(&[]).unwrap().unwrap();
    assert_eq!(right.host, "approve.example.com");
    assert_eq!(right.team, "https://your-team.cloudflareaccess.com");
    assert!(right.owner == "owner@example.com" && right.dir == Path::new("/data"));
    assert!(with(&RIGHT.map(|(name, _)| (name, " "))).unwrap().is_none());
    let wrong: [&[&str]; 5] = [
        &[
            "",
            "http://approve.example.com",
            "https://approve.example.com:8443",
            "https://approve.example.com/x",
            "https://approve",
            "approve.example.com",
        ],
        &[
            "",
            "your-team.cloudflareaccess.com",
            "https://your-team.cloudflareaccess.com:443",
            "https://your-team.cloudflareaccess.com?x",
        ],
        &["", "\"0123\"", "0123 4567", "0123,4567"],
        &[
            "",
            "owner",
            "owner@example",
            "owner@example..com",
            "mailto:owner@example.com",
            "a@example.com,b@example.com",
            "owner@example.com\tx",
            "owner\u{200b}@example.com",
        ],
        &[""],
    ];
    for ((name, _), values) in RIGHT.iter().zip(wrong) {
        for (number, value) in values.iter().enumerate() {
            let error = with(&[(name, value)]).unwrap_err();
            assert!(error.contains(name), "{name}, value {number}");
        }
    }
    for shared in ["https://mcp.example.com", "https://both.example.com"] {
        let error = with(&[(RIGHT[0].0, shared)]).unwrap_err();
        assert!(error.contains("must not be in MCP_ALLOWED_HOSTS"));
    }
}

const START: u64 = 2_000_000_000;
const HALF_AN_HOUR: u64 = 30 * 60;
const DAY: u64 = 24 * 60 * 60;

fn open(dir: &Path, now: u64) -> Queue {
    let audit = AuditLogger::with_file("test", dir.join("audit.jsonl"));
    Queue::open(dir, audit, now).unwrap()
}

/// A queue in which one mail waits, its id, and the file.
fn waiting(name: &str) -> (Queue, String, PathBuf) {
    let dir = empty_dir(&format!("approval-{name}"));
    let mut queue = open(&dir, START);
    let body = "The text.".to_string();
    let mail = Mail {
        body,
        ..Mail::default()
    };
    let id = queue.add("test", mail, START).unwrap();
    (queue, id, dir.join("queue.json"))
}

/// Both presses, at this time.
fn yes(queue: &mut Queue, id: &str, now: u64) -> Result<(), McpError> {
    let entry = queue.get(id, now).unwrap();
    queue.first_yes(id, &entry.first, now)?;
    queue.claim(id, &entry.second, now).map(|_| ())
}

fn text_is_in(file: &Path) -> bool {
    fs::read_to_string(file).unwrap().contains("The text.")
}

#[test]
fn a_mail_waits_for_thirty_minutes_and_then_its_text_is_deleted() {
    let (mut queue, id, file) = waiting("time");
    let last = START + HALF_AN_HOUR - 1;
    let entry = queue.get(&id, last).unwrap();
    queue.first_yes(&id, &entry.first, last).unwrap();
    assert!(text_is_in(&file));
    // The time is over between the two presses.
    assert!(queue.claim(&id, &entry.second, last + 1).is_err());
    queue.tidy(last + 1);
    assert!(!text_is_in(&file), "also if nobody looks");
    let entry = queue.get(&id, last + 1).unwrap();
    assert!(entry.state == State::Expired && entry.mail.is_none());
    assert!(queue.get(&id, START + 30 * DAY - 1).is_some());
    assert!(
        queue.get(&id, START + 30 * DAY).is_none(),
        "the file does not grow for ever"
    );
}

#[test]
fn nobody_can_decide_if_the_clock_was_set_back() {
    let (mut queue, id, _) = waiting("clock");
    assert_eq!(queue.get(&id, START - 60).unwrap().state, State::Waiting);
    assert_eq!(queue.get(&id, START - 61).unwrap().state, State::Expired);
}

#[test]
fn a_mail_whose_end_is_not_certain_keeps_its_text_for_a_day() {
    let (mut queue, id, file) = waiting("day");
    yes(&mut queue, &id, START).unwrap();
    // The program ends here.
    let mut queue = open(file.parent().unwrap(), START + DAY - 1);
    let entry = queue.get(&id, START + DAY - 1).unwrap();
    assert!(entry.state == State::NotCertain && entry.mail.is_some());
    queue.tidy(START + DAY);
    assert!(!text_is_in(&file));
    assert_eq!(
        queue.get(&id, START + DAY).unwrap().state,
        State::NotCertain
    );
}

#[test]
fn the_result_is_known_also_if_it_cannot_be_stored() {
    let (mut queue, id, file) = waiting("result");
    yes(&mut queue, &id, START).unwrap();
    // Like on a full disk, nothing new can be written.
    let full = file.with_extension("new");
    fs::create_dir(&full).unwrap();
    queue.finish(&id, Ok(()), START);
    assert_eq!(queue.get(&id, START).unwrap().state, State::Sent);
    assert!(text_is_in(&file));
    fs::remove_dir(&full).unwrap();
    queue.tidy(START);
    assert!(!text_is_in(&file));
    assert_eq!(
        open(file.parent().unwrap(), START)
            .get(&id, START)
            .unwrap()
            .state,
        State::Sent
    );
}

#[test]
fn only_the_last_server_that_started_with_a_folder_can_send() {
    let (mut first, id, file) = waiting("two");
    let mut second = open(file.parent().unwrap(), START);
    let error = yes(&mut first, &id, START).unwrap_err().to_string();
    assert!(error.contains("another server has started with the same folder"));
    assert!(yes(&mut second, &id, START).is_ok());
}

#[test]
fn a_file_that_cannot_be_read_or_written_stops_the_start() {
    let (_, _, file) = waiting("broken");
    let refused = || {
        let audit = AuditLogger::new("test");
        let opened = Queue::open(file.parent().unwrap(), audit, START);
        opened
            .err()
            .is_some_and(|e| e.to_string().contains("queue.json"))
    };
    for text in ["", "[", "{}"] {
        fs::write(&file, text).unwrap();
        assert!(refused(), "{text}");
    }
    fs::write(&file, "[]").unwrap();
    assert!(!refused());
    fs::create_dir(file.with_extension("new")).unwrap();
    assert!(refused(), "nothing new can be written");
}

#[test]
fn what_a_screen_does_not_show_has_a_mark() {
    let normal = "Grüße, Çiğdem! 😀 ❤️ 👩🏽‍💻 1️⃣ é\t|\u{a0}x\n\n   עדה 日本";
    assert_eq!(plain(normal), normal);
    for (text, marks) in [
        ("a\u{200b}b\u{202e}\u{ad}", "a[U+200B]b[U+202E][U+00AD]"),
        (
            "a\u{fe0f}\u{e0041}\u{e000}\u{200d}",
            "a[U+FE0F][U+E0041][U+E000][U+200D]",
        ),
        ("a\u{3164}b\u{2800}c\u{2003}", "a[U+3164]b[U+2800]c[U+2003]"),
        (
            "a    b\n\n\nc",
            "a[gap: 0 line breaks, 4 blanks]b[gap: 3 line breaks, 0 blanks]c",
        ),
        ("\n\u{2800}\n\n\u{3164}", "[gap: 3 line breaks, 2 blanks]"),
        (
            "e\u{301}\u{301}\u{301}e\u{e49}\u{e49}\u{e49}\u{489}",
            "e\u{301}\u{301}\u{301}e[4 accents]",
        ),
    ] {
        assert_eq!(
            plain(text),
            marks.replace('[', "<mark>[").replace(']', "]</mark>")
        );
    }
    // A text cannot make a mark or anything else of a page.
    assert_eq!(plain("<mark>\"&amp;"), "&lt;mark&gt;&quot;&amp;amp;");
}
