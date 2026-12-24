//! The owner's login: a token of Cloudflare Access, checked here once more.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::signature::{RsaPublicKeyComponents, RSA_PKCS1_2048_8192_SHA256};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::Value;
use tokio::time::Instant;

use super::queue::now;
use super::ApprovalSettings;
use crate::error::McpError;
use crate::tls::build_http_client;
use crate::upstream::{send_json, CallKind, Good};

/// A key that Access has withdrawn ends within this time.
const FRESH: Duration = Duration::from_secs(60 * 60);
/// As long as this the old keys count if no download works.
const VALID: Duration = Duration::from_secs(24 * 60 * 60);
/// The pause between two downloads, and after one that failed.
const PAUSE: Duration = Duration::from_secs(60);
const RETRY: Duration = Duration::from_secs(5);
/// Clocks differ a little.
const TOLERANCE: u64 = 60;

type Key = RsaPublicKeyComponents<Vec<u8>>;

#[derive(Debug, PartialEq)]
pub enum Refused {
    /// Not the owner's login. The log gets the reason, because it can also be a wrong setting.
    Stranger(&'static str),
    /// Nobody can be checked right now. This says nothing about the login.
    NoKeys,
}

pub struct Access {
    settings: ApprovalSettings,
    /// The keys and when they were loaded. Nobody holds them for long.
    keys: Mutex<Option<(HashMap<String, Key>, Instant)>>,
    /// Held during a download: no other one before this time, and whether the last one worked.
    download: tokio::sync::Mutex<(Instant, bool)>,
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: String,
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    aud: Value,
    exp: u64,
    #[serde(default)]
    nbf: u64,
    /// A service token has none.
    #[serde(default)]
    email: String,
}

impl Access {
    pub fn new(settings: ApprovalSettings) -> Self {
        Self {
            settings,
            keys: Mutex::default(),
            download: tokio::sync::Mutex::new((Instant::now(), false)),
        }
    }

    pub async fn check(&self, token: &str) -> Result<(), Refused> {
        let not_a_token = Refused::Stranger("this is no token of Access");
        let Some((signed, signature)) = token.rsplit_once('.') else {
            return Err(not_a_token);
        };
        let Some((header, claims)) = signed.split_once('.') else {
            return Err(not_a_token);
        };
        let (header, claims, signature) = (
            decoded::<Header>(header),
            decoded::<Claims>(claims),
            URL_SAFE_NO_PAD.decode(signature),
        );
        let (Some(header), Some(claims), Ok(signature)) = (header, claims, signature) else {
            return Err(not_a_token);
        };
        let (now, settings) = (now(), &self.settings);
        for (right, wrong) in [
            (header.alg == "RS256", "another algorithm"),
            (claims.exp > now, "the login is over"),
            (
                claims.nbf <= now + TOLERANCE,
                "the login is from the future",
            ),
            (
                claims.iss == settings.team,
                "not from CF_ACCESS_TEAM_DOMAIN",
            ),
            (
                names(&claims.aud, &settings.audience),
                "not for CF_ACCESS_AUD",
            ),
            (
                claims.email.eq_ignore_ascii_case(&settings.owner),
                "not the address of the owner",
            ),
        ] {
            if !right {
                return Err(Refused::Stranger(wrong));
            }
        }
        let key = self.key(&header.kid).await?;
        key.verify(&RSA_PKCS1_2048_8192_SHA256, signed.as_bytes(), &signature)
            .map_err(|_| Refused::Stranger("wrong signature"))
    }

    /// Keys that are an hour old are loaded again before they count, so a withdrawn one ends. If that does not work,
    /// they count for a day, so the owner is not locked out.
    async fn key(&self, id: &str) -> Result<Key, Refused> {
        if let Some(key) = self.stored(id, FRESH) {
            return Ok(key);
        }
        let loaded = self.load().await;
        match self.stored(id, VALID) {
            Some(key) => Ok(key),
            None if loaded => Err(Refused::Stranger("unknown signing key")),
            None => Err(Refused::NoKeys),
        }
    }

    fn stored(&self, id: &str, limit: Duration) -> Option<Key> {
        let keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        let (keys, loaded) = keys.as_ref()?;
        keys.get(id).filter(|_| loaded.elapsed() < limit).cloned()
    }

    /// Loads the keys, at most once a minute. A second request waits for the first one. Says whether the last download
    /// has worked.
    async fn load(&self) -> bool {
        let mut last = self.download.lock().await;
        if Instant::now() < last.0 {
            return last.1;
        }
        let keys = download(&self.settings.team).await;
        let worked = keys.is_ok();
        match keys {
            Ok(keys) => {
                *self.keys.lock().unwrap_or_else(PoisonError::into_inner) =
                    Some((keys, Instant::now()))
            }
            Err(e) => {
                tracing::warn!(error = %e, "the signing keys of Cloudflare Access did not come")
            }
        }
        *last = (Instant::now() + if worked { PAUSE } else { RETRY }, worked);
        worked
    }
}

/// Whether a token is for this audience. It is only used to refuse, so the signature does not matter.
pub fn is_for(token: &str, audience: &str) -> bool {
    let claims = token.split('.').nth(1).and_then(decoded::<Value>);
    claims.is_some_and(|claims| names(&claims["aud"], audience))
}

/// `aud` is one name or a list of names.
fn names(aud: &Value, audience: &str) -> bool {
    aud == audience
        || aud
            .as_array()
            .is_some_and(|all| all.iter().any(|one| one == audience))
}

fn decoded<T: DeserializeOwned>(part: &str) -> Option<T> {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).ok()?).ok()
}

async fn download(team: &str) -> Result<HashMap<String, Key>, McpError> {
    #[derive(Deserialize)]
    struct Jwk {
        kid: String,
        n: String,
        e: String,
    }
    let request = build_http_client(None, 10)?.get(format!("{team}/cdn-cgi/access/certs"));
    let set = send_json(
        "Cloudflare Access",
        request,
        CallKind::Read,
        Good::default(),
    )
    .await?;
    let mut keys = HashMap::new();
    for key in set["keys"].as_array().into_iter().flatten() {
        // Another kind of key has no `n` and `e`.
        if let Ok(Jwk { kid, n, e }) = Jwk::deserialize(key) {
            if let (Ok(n), Ok(e)) = (URL_SAFE_NO_PAD.decode(n), URL_SAFE_NO_PAD.decode(e)) {
                keys.insert(kid, Key { n, e });
            }
        }
    }
    if keys.is_empty() {
        return Err(McpError::Internal(
            "no usable key in the answer".to_string(),
        ));
    }
    Ok(keys)
}
