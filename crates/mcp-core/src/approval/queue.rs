//! Persistent queue of messages that wait for the owner.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::error::McpError;

pub const PENDING_TTL_SECS: u64 = 30 * 60;
pub const MAX_WAITING: usize = 10;
const KEEP_UNCERTAIN_SECS: u64 = 24 * 60 * 60;

pub const STATUS_WAITING: &str = "pending";
pub const STATUS_CONFIRM: &str = "confirm";
pub const STATUS_SENDING: &str = "sending";
pub const STATUS_SENT: &str = "sent";
pub const STATUS_REJECTED: &str = "rejected";
pub const STATUS_EXPIRED: &str = "expired";
pub const STATUS_NOTHING: &str = "nothing sent";
pub const STATUS_UNCERTAIN: &str = "not certain";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Receiver {
    pub name: String,
    pub address: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttachmentMeta {
    pub filename: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredMail {
    pub from_name: String,
    pub from_address: String,
    pub to: Vec<Receiver>,
    pub cc: Vec<Receiver>,
    pub bcc: Vec<Receiver>,
    pub subject: String,
    pub body: String,
    pub attachments: Vec<AttachmentMeta>,
    /// RFC 5322 bytes that go out unchanged after the owner says yes.
    pub rfc5322: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingSend {
    pub id: String,
    pub csrf_token: String,
    pub confirm_token: String,
    pub status: String,
    pub problem: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub mail: Option<StoredMail>,
}

impl PendingSend {
    pub fn open(&self) -> bool {
        self.status == STATUS_WAITING || self.status == STATUS_CONFIRM
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StoreFile {
    items: Vec<PendingSend>,
}

pub struct Queue {
    path: PathBuf,
}

impl Queue {
    pub fn open(dir: &Path) -> Result<Self, McpError> {
        fs::create_dir_all(dir).map_err(|e| {
            McpError::Config(format!(
                "the approval store cannot be written ({}): {e}",
                dir.display()
            ))
        })?;
        let probe = dir.join(".write-check");
        fs::write(&probe, b"ok").map_err(|e| {
            McpError::Config(format!(
                "the approval store cannot be written ({}): {e}",
                dir.display()
            ))
        })?;
        let _ = fs::remove_file(&probe);
        let queue = Self {
            path: dir.join("queue.json"),
        };
        queue.recover_interrupted()?;
        Ok(queue)
    }

    /// Open the same store without treating a send in progress as interrupted.
    pub fn attach(dir: &Path) -> Self {
        Self {
            path: dir.join("queue.json"),
        }
    }

    pub fn room_for_send(&self) -> Result<(), McpError> {
        let mut store = self.load()?;
        self.tidy(&mut store)?;
        self.save(&store)?;
        let waiting = store.items.iter().filter(|i| i.open()).count();
        if waiting >= MAX_WAITING {
            return Err(McpError::Validation(
                "too many messages are already waiting for approval".to_string(),
            ));
        }
        Ok(())
    }

    pub fn create(&self, mail: StoredMail) -> Result<PendingSend, McpError> {
        let mut store = self.load()?;
        self.tidy(&mut store)?;
        let waiting = store.items.iter().filter(|i| i.open()).count();
        if waiting >= MAX_WAITING {
            return Err(McpError::Validation(
                "too many messages are already waiting for approval".to_string(),
            ));
        }
        let now = unix_now();
        let item = PendingSend {
            id: random_hex(16)?,
            csrf_token: random_hex(16)?,
            confirm_token: String::new(),
            status: STATUS_WAITING.to_string(),
            problem: String::new(),
            created_at: now,
            expires_at: now + PENDING_TTL_SECS,
            mail: Some(mail),
        };
        store.items.push(item.clone());
        self.save(&store)?;
        Ok(item)
    }

    pub fn get(&self, id: &str) -> Result<PendingSend, McpError> {
        let mut store = self.load()?;
        self.tidy(&mut store)?;
        self.save(&store)?;
        store
            .items
            .into_iter()
            .find(|i| i.id == id)
            .ok_or_else(|| McpError::NotFound("unknown approval request".to_string()))
    }

    pub fn begin_confirm(&self, id: &str, csrf: &str) -> Result<(), McpError> {
        self.step(id, |item, now| {
            if item.status != STATUS_WAITING || item.csrf_token != csrf || csrf.is_empty() {
                return false;
            }
            if item.expires_at <= now {
                return false;
            }
            item.status = STATUS_CONFIRM.to_string();
            item.confirm_token = random_hex(16).unwrap_or_default();
            item.problem.clear();
            !item.confirm_token.is_empty()
        })
    }

    pub fn reject(&self, id: &str, token: &str) -> Result<(), McpError> {
        self.step(id, |item, now| {
            if !item.open() || token.is_empty() || item.expires_at <= now {
                return false;
            }
            if token != item.csrf_token && token != item.confirm_token {
                return false;
            }
            item.status = STATUS_REJECTED.to_string();
            item.problem.clear();
            true
        })?;
        let mut store = self.load()?;
        self.tidy(&mut store)?;
        self.save(&store)
    }

    pub fn check_confirm(&self, id: &str, token: &str) -> Result<PendingSend, McpError> {
        let item = self.get(id)?;
        if item.status != STATUS_CONFIRM || token.is_empty() || item.confirm_token != token {
            return Err(McpError::Forbidden(
                "this step is not open any more".to_string(),
            ));
        }
        Ok(item)
    }

    /// Only one caller can win. After this the send runs even if the browser leaves.
    pub fn claim(&self, id: &str, token: &str) -> Result<PendingSend, McpError> {
        let mut claimed = None;
        self.step(id, |item, now| {
            if item.status != STATUS_CONFIRM
                || token.is_empty()
                || item.confirm_token != token
                || item.expires_at <= now
            {
                return false;
            }
            item.status = STATUS_SENDING.to_string();
            item.csrf_token.clear();
            item.confirm_token.clear();
            item.problem.clear();
            claimed = Some(item.clone());
            true
        })?;
        claimed.ok_or_else(|| McpError::Forbidden("this step is not open any more".to_string()))
    }

    pub fn finish(&self, id: &str, status: &str) -> Result<(), McpError> {
        let mut store = self.load()?;
        if let Some(item) = store.items.iter_mut().find(|i| i.id == id) {
            if item.status == STATUS_SENDING {
                item.status = status.to_string();
            }
        }
        self.tidy(&mut store)?;
        self.save(&store)
    }

    pub fn set_problem(&self, id: &str, problem: &str) -> Result<(), McpError> {
        self.step(id, |item, _| {
            if !item.open() {
                return false;
            }
            item.problem = problem.to_string();
            true
        })
    }

    pub fn tidy_now(&self) -> Result<(), McpError> {
        let mut store = self.load()?;
        self.tidy(&mut store)?;
        self.save(&store)
    }

    fn recover_interrupted(&self) -> Result<(), McpError> {
        let mut store = self.load()?;
        for item in &mut store.items {
            if item.status == STATUS_SENDING {
                item.status = STATUS_UNCERTAIN.to_string();
            }
        }
        self.tidy(&mut store)?;
        self.save(&store)
    }

    fn step(
        &self,
        id: &str,
        f: impl FnOnce(&mut PendingSend, u64) -> bool,
    ) -> Result<(), McpError> {
        let mut store = self.load()?;
        self.tidy(&mut store)?;
        let now = unix_now();
        let Some(item) = store.items.iter_mut().find(|i| i.id == id) else {
            return Err(McpError::NotFound("unknown approval request".to_string()));
        };
        if !f(item, now) {
            self.save(&store)?;
            return Err(McpError::Forbidden(
                "this step is not open any more".to_string(),
            ));
        }
        self.save(&store)
    }

    fn tidy(&self, store: &mut StoreFile) -> Result<(), McpError> {
        let now = unix_now();
        for item in &mut store.items {
            if item.open() && (item.expires_at <= now || item.created_at > now + 60) {
                item.status = STATUS_EXPIRED.to_string();
            }
            if item.status == STATUS_SENDING && item.expires_at + 60 * 60 <= now {
                item.status = STATUS_UNCERTAIN.to_string();
            }
            let drop_mail = matches!(
                item.status.as_str(),
                STATUS_SENT | STATUS_REJECTED | STATUS_EXPIRED | STATUS_NOTHING
            ) || (item.status == STATUS_UNCERTAIN
                && item.created_at + KEEP_UNCERTAIN_SECS <= now);
            if drop_mail {
                item.mail = None;
                item.csrf_token.clear();
                item.confirm_token.clear();
            }
        }
        Ok(())
    }

    fn load(&self) -> Result<StoreFile, McpError> {
        match fs::read(&self.path) {
            Ok(bytes) if bytes.is_empty() => Ok(StoreFile::default()),
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| McpError::Internal(format!("the approval store cannot be read: {e}"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(StoreFile::default()),
            Err(e) => Err(McpError::Internal(format!(
                "the approval store cannot be read: {e}"
            ))),
        }
    }

    fn save(&self, store: &StoreFile) -> Result<(), McpError> {
        let tmp = self.path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(store).map_err(|e| {
            McpError::Internal(format!("the approval store cannot be written: {e}"))
        })?;
        fs::write(&tmp, bytes).map_err(|e| {
            McpError::Internal(format!("the approval store cannot be written: {e}"))
        })?;
        fs::rename(&tmp, &self.path).map_err(|e| {
            McpError::Internal(format!("the approval store cannot be written: {e}"))
        })?;
        Ok(())
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_hex(n: usize) -> Result<String, McpError> {
    let mut buf = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut buf);
    Ok(hex::encode(buf))
}
