//! The mails that wait for the owner. They are in memory and in one file.

use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Write};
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
const FILE: &str = "queue.json";
/// Who has started last with this folder. Nobody else may write the queue, so that no mail goes out twice.
const OWNER: &str = "server";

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
    pub size: usize,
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
    /// The name of this start in `OWNER`.
    server: String,
    audit: AuditLogger,
    entries: Vec<Entry>,
    /// The file does not have the last change yet.
    behind: bool,
}

impl Queue {
    pub fn open(dir: &Path, audit: AuditLogger, now: u64) -> Result<Self, McpError> {
        let cannot = |e: io::Error| {
            let file = dir.join(FILE);
            McpError::Config(format!(
                "the approval page cannot use {}: {e}",
                file.display()
            ))
        };
        fs::create_dir_all(dir).map_err(cannot)?;
        let server = one_time();
        let named = create(&dir.join(OWNER)).and_then(|mut file| file.write_all(server.as_bytes()));
        named.map_err(cannot)?;
        let mut entries: Vec<Entry> = match fs::read(dir.join(FILE)) {
            Ok(text) => serde_json::from_slice(&text).map_err(|e| cannot(e.into()))?,
            Err(e) if e.kind() == ErrorKind::NotFound => vec![],
            Err(e) => return Err(cannot(e)),
        };
        for entry in entries.iter_mut().filter(|e| e.state == State::Sending) {
            entry.state = State::NotCertain;
            entry.problem = "the server ended during the send".to_string();
            let why = json!({ "error": entry.problem });
            audit.log("approval", &entry.id, "send", "unknown", &why);
        }
        tidy(&mut entries, now);
        write(dir, &server, &entries).map_err(cannot)?;
        let (dir, behind) = (dir.to_path_buf(), false);
        Ok(Self {
            dir,
            server,
            audit,
            entries,
            behind,
        })
    }

    /// Returns the id of the new entry. `tool` is the name for the log.
    pub fn add(&mut self, tool: &str, mail: Mail, now: u64) -> Result<String, McpError> {
        let id = one_time();
        self.change(now, |entries| {
            if entries.iter().filter(|e| e.open()).count() >= MAX_WAITING {
                let full = format!("{MAX_WAITING} mails wait for the owner already");
                return Err(McpError::Forbidden(full));
            }
            entries.push(Entry {
                id: id.clone(),
                state: State::Waiting,
                first: one_time(),
                second: one_time(),
                problem: String::new(),
                created: now,
                mail: Some(mail),
            });
            Ok(())
        })?;
        self.audit.log(tool, &id, "request", "waiting", &json!({}));
        Ok(id)
    }

    pub fn get(&mut self, id: &str, now: u64) -> Option<Entry> {
        self.tidy(now);
        self.entries.iter().find(|e| e.id == id).cloned()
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

    /// What became of the send. If it is certain that nothing went out, the owner can decide again. The page says it as
    /// long as the program runs, also if the disk is full.
    pub fn finish(&mut self, id: &str, res: Result<(), McpError>, now: u64) {
        if let Some(entry) = self.entries.iter_mut().find(|e| e.id == id) {
            entry.state = match &res {
                Ok(()) => State::Sent,
                Err(e) if e.is_final() => State::Waiting,
                Err(_) => State::NotCertain,
            };
            entry.problem = match res {
                Ok(()) => String::new(),
                Err(McpError::NotSent(why) | McpError::Internal(why)) => why,
                Err(e) => e.to_string(),
            };
            (entry.first, entry.second) = (one_time(), one_time());
            self.behind = true;
        }
        self.tidy(now);
    }

    /// Deletes what is not needed any more. It writes only if there is something new.
    pub fn tidy(&mut self, now: u64) {
        self.behind |= tidy(&mut self.entries, now);
        if self.behind {
            self.behind = write(&self.dir, &self.server, &self.entries).is_err();
        }
    }

    fn press<T>(
        &mut self,
        id: &str,
        now: u64,
        fits: impl Fn(&Entry) -> bool,
        then: impl FnOnce(&mut Entry) -> Option<T>,
    ) -> Result<T, McpError> {
        self.change(now, |entries| {
            let entry = entries
                .iter_mut()
                .find(|e| e.id == id && e.open() && fits(e));
            let closed = || McpError::Forbidden("this step is not open any more".to_string());
            entry.and_then(then).ok_or_else(closed)
        })
    }

    /// A change counts only if it is on the disk.
    fn change<T>(
        &mut self,
        now: u64,
        change: impl FnOnce(&mut Vec<Entry>) -> Result<T, McpError>,
    ) -> Result<T, McpError> {
        let mut next = self.entries.clone();
        tidy(&mut next, now);
        let done = change(&mut next)?;
        tidy(&mut next, now);
        let stored = write(&self.dir, &self.server, &next);
        stored.map_err(|e| McpError::Internal(format!("the queue cannot be stored: {e}")))?;
        (self.entries, self.behind) = (next, false);
        Ok(done)
    }
}

/// An empty file that only the user of the program can read.
fn create(path: &Path) -> io::Result<fs::File> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

/// Either the old file is there or the new one, also after a power cut.
fn write(dir: &Path, server: &str, entries: &[Entry]) -> io::Result<()> {
    let write = || {
        if fs::read_to_string(dir.join(OWNER))? != server {
            let other = "another server has started with the same folder";
            return Err(io::Error::other(other));
        }
        let new = dir.join("queue.new");
        let mut file = create(&new)?;
        file.write_all(&serde_json::to_vec(entries)?)?;
        file.sync_all()?;
        fs::rename(new, dir.join(FILE))?;
        #[cfg(unix)]
        fs::File::open(dir)?.sync_all()?;
        Ok(())
    };
    write().inspect_err(|e| tracing::error!(error = %e, "the approval queue cannot be stored"))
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
