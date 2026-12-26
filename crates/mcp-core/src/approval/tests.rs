//! Settings, time, disk and marks. Login, page and send together stand in `proton-mcp`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::{fs, io, thread};

use super::page::{html, plain};
use super::queue::{Mail, Queue, State};
use super::ApprovalSettings;
use crate::audit::AuditLogger;
use crate::error::McpError;
use crate::test_support::{break_or_repair, empty_dir};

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

/// A queue in which one mail waits, its id, and the folder.
fn waiting(name: &str) -> (Queue, String, PathBuf) {
    let dir = empty_dir(&format!("approval-{name}"));
    let mut queue = open(&dir, START);
    let body = "The text.".to_string();
    let mail = Mail {
        body,
        ..Mail::default()
    };
    let id = queue.add("test", mail, START).unwrap();
    (queue, id, dir)
}

/// Both presses, at this time.
fn yes(queue: &mut Queue, id: &str, now: u64) -> Result<(), McpError> {
    let entry = queue.get(id, now).unwrap();
    queue.first_yes(id, &entry.first, now)?;
    queue.claim(id, &entry.second, now).map(|_| ())
}

fn text_is_in(dir: &Path) -> bool {
    let read = |file: io::Result<fs::DirEntry>| fs::read_to_string(file.unwrap().path());
    let mut files = fs::read_dir(dir).unwrap().map(read);
    files.any(|text| text.unwrap().contains("The text."))
}

fn directory_bytes(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fs::read_dir(dir)
        .unwrap()
        .map(|file| {
            let file = file.unwrap();
            (
                file.file_name().into_string().unwrap(),
                fs::read(file.path()).unwrap(),
            )
        })
        .collect()
}

#[test]
fn a_mail_waits_for_thirty_minutes_and_then_its_text_is_deleted() {
    let (mut queue, id, dir) = waiting("time");
    let last = START + HALF_AN_HOUR - 1;
    let entry = queue.get(&id, last).unwrap();
    for (seconds, time) in [
        (0, "another 30 minutes"),
        (61, "another 28 minutes"),
        (29 * 60, "another 1 minute"),
        (29 * 60 + 1, "less than a minute"),
    ] {
        let sentence = format!("<p>You can decide for {time}.</p>");
        assert!(html(&entry, None, START + seconds).contains(&sentence));
    }
    assert!(queue.claim(&id, &entry.second, last).is_err(), "two steps");
    queue.first_yes(&id, &entry.first, last).unwrap();
    assert!(text_is_in(&dir));
    // The time is over between the two presses.
    assert!(queue.claim(&id, &entry.second, last + 1).is_err());
    queue.tidy(last + 1);
    assert!(!text_is_in(&dir), "also if nobody looks");
    let entry = queue.get(&id, last + 1).unwrap();
    assert!(entry.state == State::Expired && entry.mail.is_none());
    assert!(queue.get(&id, START + 30 * DAY - 1).is_some());
    assert!(
        queue.get(&id, START + 30 * DAY).is_none(),
        "the file does not grow for ever"
    );
}

#[test]
fn a_try_that_did_not_send_gives_new_values_but_no_more_time() {
    let (mut queue, id, _) = waiting("again");
    let old = queue.get(&id, START).unwrap();
    yes(&mut queue, &id, START + 60).unwrap();
    let off = McpError::NotSent("Bridge is off".to_string());
    queue.finish(&id, Err(off), START + 60);
    let new = queue.get(&id, START + 60).unwrap();
    for (one, other) in [
        (&old.first, &new.first),
        (&old.second, &new.second),
        (&new.first, &new.second),
    ] {
        assert!(one[..16] != other[..16] && one[16..] != other[16..]);
    }
    let mut state = |now| queue.get(&id, now).unwrap().state;
    assert_eq!(state(START + HALF_AN_HOUR - 1), State::Waiting);
    assert_eq!(state(START + HALF_AN_HOUR), State::Expired);
}

#[test]
fn nobody_can_decide_if_the_clock_was_set_back() {
    let (mut queue, id, _) = waiting("clock");
    assert_eq!(queue.get(&id, START - 60).unwrap().state, State::Waiting);
    assert_eq!(queue.get(&id, START - 61).unwrap().state, State::Expired);
}

#[test]
fn a_mail_whose_end_is_not_certain_keeps_its_text_for_a_day() {
    let (mut queue, id, dir) = waiting("day");
    yes(&mut queue, &id, START).unwrap();
    // The program ends here, and a crash has left two files behind.
    for left in ["queue-1.json", "queue-2.0123456789abcdef0123456789abcdef"] {
        fs::write(dir.join(left), "The text.").unwrap();
    }
    let mut queue = open(&dir, START + DAY - 1);
    let entry = queue.get(&id, START + DAY - 1).unwrap();
    assert!(entry.state == State::NotCertain && entry.mail.is_some());
    queue.tidy(START + DAY);
    assert!(!text_is_in(&dir));
    let entry = queue.get(&id, START + DAY).unwrap();
    assert!(entry.state == State::NotCertain && entry.problem.is_empty());
}

#[test]
fn the_result_is_known_also_if_it_cannot_be_stored() {
    let (mut queue, id, dir) = waiting("result");
    yes(&mut queue, &id, START).unwrap();
    break_or_repair(&dir);
    queue.finish(&id, Ok(()), START);
    assert_eq!(queue.get(&id, START).unwrap().state, State::Sent);
    break_or_repair(&dir);
    assert!(text_is_in(&dir));
    queue.tidy(START);
    assert!(!text_is_in(&dir));
    let entry = open(&dir, START).get(&id, START).unwrap();
    assert_eq!(entry.state, State::Sent);
}

#[test]
fn two_servers_with_one_folder_take_each_step_once() {
    let (mut first, id, dir) = waiting("two");
    let mut second = open(&dir, START);
    // The first one goes on, also if the second one has ended by now.
    let entry = first.get(&id, START).unwrap();
    first.first_yes(&id, &entry.first, START).unwrap();
    assert!(second.claim(&id, &entry.second, START).is_ok());
    assert!(first.claim(&id, &entry.second, START).is_err());
    second.finish(&id, Ok(()), START);
    for queue in [&mut first, &mut second] {
        assert_eq!(queue.get(&id, START).unwrap().state, State::Sent);
    }
    // Both write from the same state. The one that is late loses, also if the other one is two steps further.
    for _ in 0..2 {
        assert!(first.store(&[]).unwrap() && !second.store(&[]).unwrap());
    }
}

#[test]
fn a_send_without_a_result_is_not_certain_after_a_while() {
    // The server that sends has ended in the middle, and nobody starts it again.
    let (mut queue, id, dir) = waiting("ended");
    yes(&mut open(&dir, START), &id, START).unwrap();
    let limit = START + HALF_AN_HOUR + 10 * 60;
    assert_eq!(queue.get(&id, limit - 1).unwrap().state, State::Sending);
    let entry = queue.get(&id, limit).unwrap();
    assert!(entry.state == State::NotCertain && entry.mail.is_some());
}

/// What five servers get if they all do this at the same moment.
fn at_once<T: Send>(servers: &mut [Queue], act: impl Fn(&mut Queue) -> T + Sync) -> Vec<T> {
    let act = &act;
    thread::scope(|scope| {
        let start = |queue| scope.spawn(move || act(queue));
        let all: Vec<_> = servers.iter_mut().map(start).collect();
        all.into_iter().map(|one| one.join().unwrap()).collect()
    })
}

#[test]
fn five_servers_at_the_same_moment_lose_no_mail_and_send_none_twice() {
    let dir = empty_dir("approval-five");
    let mut servers: Vec<_> = (0..5).map(|_| open(&dir, START)).collect();
    let add = |queue: &mut Queue| queue.add("test", Mail::default(), START);
    let two = |queue: &mut Queue| [add(queue).unwrap(), add(queue).unwrap()];
    let ids = at_once(&mut servers, two).concat();
    assert!(add(&mut servers[0]).is_err(), "ten wait already");
    let mut confirm = |id: String| {
        let entry = servers[0].get(&id, START).unwrap();
        servers[0].first_yes(&id, &entry.first, START).unwrap();
        (id, entry.second)
    };
    let steps: Vec<_> = ids.into_iter().map(&mut confirm).collect();
    let press = |queue: &mut Queue| {
        let took = |(id, value): &&(String, String)| queue.claim(id, value, START).is_ok();
        steps.iter().filter(took).count()
    };
    let sent: usize = at_once(&mut servers, press).iter().sum();
    assert_eq!(sent, 10);
}

#[test]
fn a_file_that_cannot_be_read_or_written_stops_the_start() {
    let dir = empty_dir("approval-broken");
    let start = || {
        let opened = Queue::open(&dir, AuditLogger::new("test"), START);
        opened.err().map(|e| e.to_string())
    };
    for text in ["", "[", "[]"] {
        fs::write(dir.join("queue-7.json"), text).unwrap();
        assert!(start().unwrap().contains("queue-7.json"), "{text}");
    }
    fs::write(dir.join("queue-7.json"), "[[],[]]").unwrap();
    assert_eq!(start(), None);
    break_or_repair(&dir);
    assert!(start().unwrap().contains(dir.to_str().unwrap()));
    break_or_repair(&dir);
}

#[test]
fn an_incompatible_queue_version_is_a_hold() {
    for name in [
        "queue.json",
        "server",
        "queue.new",
        "queue.json.tmp",
        ".write-check",
        "queue-v2.json",
        "queue-2.v2",
        "queue-2.0123",
        "queue-0.json",
        "queue-02.json",
        "queue-+2.json",
        "queue-2.json.extra",
        "future.queue",
    ] {
        let dir = empty_dir(&format!("approval-hold-{name}"));
        fs::write(dir.join(name), "[]").unwrap();
        let error = Queue::open(&dir, AuditLogger::new("test"), START)
            .err()
            .unwrap()
            .to_string();
        assert!(
            error.contains("incompatible approval queue version; HOLD"),
            "{name}: {error}"
        );
        assert!(!dir.join("queue-1.json").exists());
        assert!(dir.join(name).exists());
    }
}

#[test]
fn a_hold_preserves_recovery_artifacts() {
    let hold = "incompatible approval queue version; HOLD";
    let scenarios = vec![
        (
            "corrupt",
            "queue-3.json",
            vec![("queue-3.json", b"[".as_slice())],
        ),
        ("malformed", hold, vec![("queue-3.json.extra", b"[]")]),
        ("noncanonical", hold, vec![("queue-03.json", b"[[],[]]")]),
        (
            "ambiguous",
            hold,
            vec![("queue-3.json", b"[[],[]]"), ("queue-03.json", b"[[],[]]")],
        ),
        ("unknown", hold, vec![("future.queue", b"[]")]),
    ];
    for (name, expected, latest) in scenarios {
        let dir = empty_dir(&format!("approval-preserve-{name}"));
        let artifacts: [(&str, &[u8]); 5] = [
            ("queue-1.json", b"[[],[]]"),
            (
                "queue-1.0123456789abcdef0123456789abcdef",
                b"first temporary",
            ),
            ("queue-2.json", b"[[],[]]"),
            (
                "queue-2.fedcba9876543210fedcba9876543210",
                b"second temporary",
            ),
            ("audit.jsonl", b"audit"),
        ];
        for (artifact, bytes) in artifacts.into_iter().chain(latest) {
            fs::write(dir.join(artifact), bytes).unwrap();
        }
        let before = directory_bytes(&dir);
        let error = Queue::open(&dir, AuditLogger::new("test"), START)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains(expected), "{name}: {error}");
        assert_eq!(directory_bytes(&dir), before, "{name}");
    }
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
            "a[gap: 0 line breaks, 4 blanks]b\n[gap: 3 line breaks, 0 blanks]c",
        ),
        ("1.\n    - a", "1.\n[gap: 1 line break, 4 blanks]- a"),
        ("\n\u{2800}\n\n\u{3164}", "\n[gap: 3 line breaks, 2 blanks]"),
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
