//! The mails that wait for the owner. They are in memory and in one file.

use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind::AlreadyExists, ErrorKind::NotFound, Write};
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::audit::AuditLogger;
use crate::error::McpError;

/// So long the owner can decide.
pub const MINUTES: u64 = 30;
const MAX_WAITING: usize = 10;
const DAY: u64 = 24 * 60 * 60;
const ENDED: &str = "the server ended during the send";
const INCOMPATIBLE_FILES: [&str; 5] = [
    "queue.json",
    "queue.new",
    "queue.json.tmp",
    "server",
    ".write-check",
];

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub enum State {
    Waiting,
    /// Send was pressed, the second step is open.
    Confirm,
    Sending,
    Sent,
    Rejected,
    Expired,
    NotCertain,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Person {
    pub address: String,
    pub name: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Attachment {
    pub name: String,
    /// In base64, as it goes out.
    pub content: String,
}

/// What the owner sees, and what goes out. There is no second copy that could differ.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Mail {
    pub from: Person,
    pub to: Vec<Person>,
    pub cc: Vec<Person>,
    pub bcc: Vec<Person>,
    pub subject: String,
    pub body: String,
    pub attachments: Vec<Attachment>,
}

impl Mail {
    /// Everybody who gets it.
    pub fn receivers(&self) -> impl Iterator<Item = &Person> {
        self.to.iter().chain(&self.cc).chain(&self.bcc)
    }
}

/// A mail with the owner's yes. Only the last button makes one, nobody can copy it, and a send takes it away. So nothing
/// else can send, and each yes sends once. `scripts/send_guard.sh` counts everybody who gets hold of one.
pub struct Approved(Mail);

impl Deref for Approved {
    type Target = Mail;
    fn deref(&self) -> &Mail {
        &self.0
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    pub state: State,
    /// The one-time values of the first and of the second step.
    pub first: String,
    pub second: String,
    /// Why the last yes did not send, or why its end is not certain.
    pub problem: String,
    pub created: u64,
    pub mail: Option<Mail>,
}

impl Entry {
    /// Whether the owner can still decide.
    pub fn open(&self) -> bool {
        matches!(self.state, State::Waiting | State::Confirm)
    }

    pub fn expires(&self) -> u64 {
        self.created + MINUTES * 60
    }
}

pub struct Queue {
    dir: PathBuf,
    audit: AuditLogger,
    entries: Vec<Entry>,
    /// The number of the file with these entries, and the names of the last changes in it.
    number: u64,
    changes: Vec<String>,
    /// Why the file does not have the last change.
    problem: String,
}

impl Queue {
    pub fn open(dir: &Path, audit: AuditLogger, now: u64) -> Result<Self, McpError> {
        let mut queue = Self {
            dir: dir.to_path_buf(),
            audit,
            entries: vec![],
            number: 0,
            changes: vec![],
            problem: String::new(),
        };
        // If this does not work, the next step says why.
        let _ = fs::create_dir_all(dir);
        let ended = queue.change(now, |entries| {
            let sending = entries.iter_mut().filter(|e| e.state == State::Sending);
            let ended = sending.map(|entry| {
                entry.state = State::NotCertain;
                entry.problem = ENDED.to_string();
                entry.clone()
            });
            Ok(ended.collect::<Vec<_>>())
        });
        let ended = ended.map_err(|_| {
            let (dir, why) = (dir.display(), &queue.problem);
            McpError::Config(format!("the approval page cannot use {dir}: {why}"))
        })?;
        for Entry { id, problem, .. } in ended {
            let why = json!({ "error": problem });
            queue.audit.log("approval", &id, "send", "unknown", &why);
        }
        Ok(queue)
    }

    /// Returns the id of the new entry. `tool` is the name for the log.
    pub fn add(&mut self, tool: &str, mail: Mail, now: u64) -> Result<String, McpError> {
        let entry = Entry {
            id: one_time(),
            state: State::Waiting,
            first: one_time(),
            second: one_time(),
            problem: String::new(),
            created: now,
            mail: Some(mail),
        };
        self.change(now, |entries| {
            if entries.iter().filter(|e| e.open()).count() >= MAX_WAITING {
                let full = format!("{MAX_WAITING} mails wait for the owner already");
                return Err(McpError::Forbidden(full));
            }
            entries.push(entry.clone());
            Ok(())
        })?;
        let id = entry.id;
        self.audit.log(tool, &id, "request", "waiting", &json!({}));
        Ok(id)
    }

    pub fn get(&mut self, id: &str, now: u64) -> Option<Entry> {
        self.tidy(now);
        let mut entry = self.entries.iter().find(|e| e.id == id).cloned()?;
        if !self.problem.is_empty() {
            entry.problem.clone_from(&self.problem);
        }
        Some(entry)
    }

    /// Send was pressed. The second step opens. An old problem stays on the page, so that nothing on it moves.
    pub fn first_yes(&mut self, id: &str, value: &str, now: u64) -> Result<(), McpError> {
        let fits = |e: &Entry| e.state == State::Waiting && value == e.first;
        self.press(id, now, fits, |e| {
            e.state = State::Confirm;
            Some(())
        })
    }

    /// No counts in both steps, also on a page of the first one that is still open somewhere.
    pub fn no(&mut self, id: &str, value: &str, now: u64) -> Result<(), McpError> {
        let fits = |e: &Entry| value == e.first || value == e.second;
        self.press(id, now, fits, |e| {
            e.state = State::Rejected;
            Some(())
        })?;
        self.audit
            .log("approval", id, "send", "rejected", &json!({}));
        Ok(())
    }

    /// The last yes. It works once, because the entry is not open any more after it.
    pub fn claim(&mut self, id: &str, value: &str, now: u64) -> Result<Approved, McpError> {
        let fits = |e: &Entry| e.state == State::Confirm && value == e.second;
        self.press(id, now, fits, |e| {
            e.state = State::Sending;
            e.problem.clear();
            e.mail.clone().map(Approved)
        })
    }

    /// What became of the send. If it is certain that nothing went out, the owner can decide again.
    pub fn finish(&mut self, id: &str, res: Result<(), McpError>, now: u64) {
        let (state, problem) = match res {
            Ok(()) => (State::Sent, String::new()),
            Err(McpError::NotSent(why)) => (State::Waiting, why),
            Err(McpError::Internal(why)) => (State::NotCertain, why),
            Err(e) if e.is_final() => (State::Waiting, e.to_string()),
            Err(e) => (State::NotCertain, e.to_string()),
        };
        let set = |entries: &mut Vec<Entry>| {
            for entry in entries.iter_mut().filter(|e| e.id == id) {
                (entry.state, entry.problem) = (state, problem.clone());
                (entry.first, entry.second) = (one_time(), one_time());
            }
            Ok(())
        };
        if self.change(now, set).is_err() {
            // The page says it as long as the program runs, also if the disk is full.
            let _ = set(&mut self.entries);
        }
    }

    /// Deletes what is not needed any more. It writes only if there is something new, or if the last time did not work.
    pub fn tidy(&mut self, now: u64) {
        let _ = self.catch_up();
        if tidy(&mut self.entries, now) || !self.problem.is_empty() {
            let _ = self.change(now, |_| Ok(()));
        }
    }

    fn press<T>(
        &mut self,
        id: &str,
        now: u64,
        fits: impl Fn(&Entry) -> bool,
        then: impl Fn(&mut Entry) -> Option<T>,
    ) -> Result<T, McpError> {
        self.change(now, |entries| {
            let entry = entries
                .iter_mut()
                .find(|e| e.id == id && e.open() && fits(e));
            let closed = || McpError::Forbidden("this step is not open any more".to_string());
            entry.and_then(&then).ok_or_else(closed)
        })
    }

    /// A change counts only if it is on the disk. If another server with the same folder was faster, it is tried again
    /// on top of that.
    fn change<T>(
        &mut self,
        now: u64,
        change: impl Fn(&mut Vec<Entry>) -> Result<T, McpError>,
    ) -> Result<T, McpError> {
        loop {
            let ready = self.catch_up();
            let mut next = self.entries.clone();
            tidy(&mut next, now);
            let done = change(&mut next)?;
            tidy(&mut next, now);
            match ready.and_then(|()| self.store(&next)) {
                Ok(true) => {
                    self.problem.clear();
                    return Ok(done);
                }
                Ok(false) => {}
                Err(e) => {
                    self.problem = format!("the queue cannot be read or written: {e}");
                    tracing::error!(error = %e, "the approval queue cannot be read or written");
                    return Err(McpError::Internal(self.problem.clone()));
                }
            }
        }
    }

    /// Goes on from the newest file, whichever server has made it.
    fn catch_up(&mut self) -> io::Result<()> {
        let (number, old) = newest(&self.dir)?;
        if number != self.number && number != 0 {
            let file = self.file(number);
            let text = match fs::read(&file) {
                // There is a newer one by now.
                Err(e) if e.kind() == NotFound => return self.catch_up(),
                text => text?,
            };
            let broken = |e| io::Error::other(format!("{}: {e}", file.display()));
            let state = serde_json::from_slice(&text).map_err(broken)?;
            (self.number, (self.changes, self.entries)) = (number, state);
        }
        for name in old {
            let _ = fs::remove_file(self.dir.join(name));
        }
        Ok(())
    }

    /// Every change makes the file with the next number, and only one server can make it, because a link never replaces
    /// a file. So two servers with the same folder cannot both take a step, and no mail goes out twice. The old file
    /// goes when the new one is on the disk, also for a power cut. Returns whether the change counts.
    pub(super) fn store(&mut self, entries: &[Entry]) -> io::Result<bool> {
        let (number, change) = (self.number + 1, one_time());
        let mut changes = self.changes.clone();
        changes.truncate(99);
        changes.insert(0, change.clone());
        let new = self.dir.join(format!("queue-{number}.{change}"));
        let made = create(&new).and_then(|mut file| {
            file.write_all(&serde_json::to_vec(&(changes, entries))?)?;
            file.sync_all()?;
            fs::hard_link(&new, self.file(number))?;
            #[cfg(unix)]
            fs::File::open(&self.dir)
                .and_then(|dir| dir.sync_all())
                .inspect_err(|_| drop(fs::remove_file(self.file(number))))?;
            Ok(())
        });
        let _ = fs::remove_file(new);
        match made {
            Err(e) if [AlreadyExists, NotFound].contains(&e.kind()) => return Ok(false),
            made => made?,
        }
        // The number was free again if another server is two steps further. Then its file does not have this change.
        self.catch_up()?;
        Ok(self.changes.contains(&change))
    }

    fn file(&self, number: u64) -> PathBuf {
        self.dir.join(format!("queue-{number}.json"))
    }
}

fn incompatible(name: &str) -> io::Error {
    io::Error::other(format!("incompatible approval queue version; HOLD: {name}"))
}

/// The number of the newest file and what is older, 0 if there is none yet.
fn newest(dir: &Path) -> io::Result<(u64, Vec<String>)> {
    let mut files = vec![];
    for file in fs::read_dir(dir)? {
        let name = file?.file_name().into_string().unwrap_or_default();
        if name == "audit.jsonl" {
            continue;
        }
        if INCOMPATIBLE_FILES.contains(&name.as_str()) {
            return Err(incompatible(&name));
        }
        let mut parts = name.split('.');
        let number = parts
            .next()
            .and_then(|part| part.strip_prefix("queue-"))
            .and_then(|number| {
                if number.is_empty()
                    || !number.bytes().all(|b| b.is_ascii_digit())
                    || (number.len() > 1 && number.starts_with('0'))
                {
                    None
                } else {
                    number.parse::<u64>().ok()
                }
            })
            .filter(|number| *number > 0);
        let suffix = parts.next();
        let artifact = match (number, suffix, parts.next()) {
            (Some(number), Some("json"), None) => Some((number, true)),
            (Some(number), Some(change), None)
                if change.len() == 32
                    && change
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
            {
                Some((number, false))
            }
            _ => None,
        };
        let Some((number, whole)) = artifact else {
            return Err(incompatible(&name));
        };
        files.push(((number, whole), name));
    }
    let whole = files.iter().filter(|((_, whole), _)| *whole);
    let newest = whole.map(|((number, _), _)| *number).max().unwrap_or(0);
    let old = files
        .iter()
        .filter(|(file, _)| *file < (newest, true))
        .map(|(_, name)| name.clone())
        .collect();
    Ok((newest, old))
}

/// An empty file that only the user of the program can read.
fn create(path: &Path) -> io::Result<fs::File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

/// Closes what is too old, and deletes the mail after the decision. Whether something has changed.
fn tidy(entries: &mut Vec<Entry>, now: u64) -> bool {
    let before = entries.len();
    entries.retain(|e| now < e.created + 30 * DAY);
    let mut changed = entries.len() != before;
    for entry in entries {
        // From the future: the clock was set back, so nobody knows how old the mail is.
        if entry.open() && (now >= entry.expires() || entry.created > now + 60) {
            entry.state = State::Expired;
        }
        // No send takes ten minutes. Its server has ended, and nobody else knows the result.
        if entry.state == State::Sending && now >= entry.expires() + 10 * 60 {
            entry.state = State::NotCertain;
            entry.problem = ENDED.to_string();
            changed = true;
        }
        let needed = match entry.state {
            State::Waiting | State::Confirm | State::Sending => true,
            // The owner may want to compare it with the mailbox.
            State::NotCertain => now < entry.created + DAY,
            State::Sent | State::Rejected | State::Expired => false,
        };
        if !needed && entry.mail.take().is_some() {
            entry.problem.clear();
            changed = true;
        }
    }
    changed
}

pub fn now() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.unwrap_or_default().as_secs()
}

fn one_time() -> String {
    let mut value = [0; 16];
    let filled = SystemRandom::new().fill(&mut value);
    filled.expect("the system has random numbers");
    hex::encode(value)
}
