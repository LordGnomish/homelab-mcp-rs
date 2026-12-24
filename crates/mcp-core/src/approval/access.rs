//! Check a Cloudflare Access login: signature, audience, issuer, time, owner e-mail.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::signature::Verifier;
use rsa::{BigUint, RsaPublicKey};
use serde::Deserialize;
use sha2::Sha256;
use tokio::sync::Mutex;

use crate::error::McpError;
use crate::tls::build_http_client;
use crate::upstream::{self, CallKind, Good};

use super::settings::ApprovalSettings;

const CLOCK_TOLERANCE_SECS: u64 = 60;
const KEYS_FRESH: Duration = Duration::from_secs(60 * 60);
const KEYS_PAUSE: Duration = Duration::from_secs(60);
const KEYS_RETRY: Duration = Duration::from_secs(5);

/// A verified owner login.
#[derive(Debug, Clone)]
pub struct Identity {
    pub email: String,
}

/// Why a login was refused, or why it cannot be checked.
#[derive(Debug)]
pub enum AccessError {
    /// The signing keys could not be loaded and none are stored.
    NoKeys,
    /// The login is not the owner's.
    Refused,
}

#[derive(Clone)]
pub struct AccessVerifier {
    settings: ApprovalSettings,
    inner: Arc<Mutex<KeyCache>>,
}

struct KeyCache {
    keys: HashMap<String, RsaPublicKey>,
    loaded: Option<Instant>,
    next: Instant,
    failed: bool,
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
    kid: String,
}

#[derive(Deserialize)]
struct JwtClaims {
    iss: String,
    aud: serde_json::Value,
    exp: i64,
    #[serde(default)]
    nbf: i64,
    #[serde(default)]
    email: String,
}

#[derive(Deserialize)]
struct JwkSet {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Jwk {
    kid: String,
    kty: String,
    n: String,
    e: String,
}

impl AccessVerifier {
    pub fn new(settings: ApprovalSettings) -> Self {
        Self {
            settings,
            inner: Arc::new(Mutex::new(KeyCache {
                keys: HashMap::new(),
                loaded: None,
                next: Instant::now(),
                failed: false,
            })),
        }
    }

    pub async fn verify(&self, token: &str) -> Result<Identity, AccessError> {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return Err(AccessError::Refused);
        }
        let header: JwtHeader = decode_json(parts[0]).map_err(|_| AccessError::Refused)?;
        if header.alg != "RS256" || header.kid.is_empty() {
            return Err(AccessError::Refused);
        }
        let claims: JwtClaims = decode_json(parts[1]).map_err(|_| AccessError::Refused)?;
        let now = unix_now();
        if claims.exp <= now {
            return Err(AccessError::Refused);
        }
        if claims.nbf > now + CLOCK_TOLERANCE_SECS as i64 {
            return Err(AccessError::Refused);
        }
        if claims.iss.trim_end_matches('/') != self.settings.team_domain.trim_end_matches('/') {
            return Err(AccessError::Refused);
        }
        if !audience_contains(&claims.aud, &self.settings.audience) {
            return Err(AccessError::Refused);
        }
        let key = self.key(&header.kid).await?;
        let signing = format!("{}.{}", parts[0], parts[1]);
        let sig = URL_SAFE_NO_PAD
            .decode(parts[2])
            .map_err(|_| AccessError::Refused)?;
        let signature = Signature::try_from(sig.as_slice()).map_err(|_| AccessError::Refused)?;
        let verifying = VerifyingKey::<Sha256>::new(key);
        verifying
            .verify(signing.as_bytes(), &signature)
            .map_err(|_| AccessError::Refused)?;
        let email = claims.email.trim().to_ascii_lowercase();
        if email.is_empty() {
            return Err(AccessError::Refused);
        }
        if email != self.settings.owner_email {
            return Err(AccessError::Refused);
        }
        Ok(Identity { email })
    }

    async fn key(&self, kid: &str) -> Result<RsaPublicKey, AccessError> {
        {
            let cache = self.inner.lock().await;
            if let Some(key) = cache.keys.get(kid) {
                let stale = cache
                    .loaded
                    .map(|t| t.elapsed() >= KEYS_FRESH)
                    .unwrap_or(true);
                if stale {
                    let this = self.clone();
                    tokio::spawn(async move {
                        let _ = this.refresh().await;
                    });
                }
                return Ok(key.clone());
            }
        }
        self.refresh().await?;
        let cache = self.inner.lock().await;
        cache.keys.get(kid).cloned().ok_or(AccessError::Refused)
    }

    async fn refresh(&self) -> Result<(), AccessError> {
        let mut cache = self.inner.lock().await;
        if Instant::now() < cache.next {
            if cache.keys.is_empty() && cache.failed {
                return Err(AccessError::NoKeys);
            }
            return Ok(());
        }
        match load_keys(&self.settings.certs_url).await {
            Ok(keys) => {
                cache.keys = keys;
                cache.loaded = Some(Instant::now());
                cache.next = Instant::now() + KEYS_PAUSE;
                cache.failed = false;
                Ok(())
            }
            Err(_) => {
                cache.next = Instant::now() + KEYS_RETRY;
                cache.failed = true;
                if cache.keys.is_empty() {
                    Err(AccessError::NoKeys)
                } else {
                    // A failed download does not lock the owner out.
                    Ok(())
                }
            }
        }
    }
}

async fn load_keys(url: &str) -> Result<HashMap<String, RsaPublicKey>, McpError> {
    let client = build_http_client(None, 10)?;
    let req = client.get(url);
    let value =
        upstream::send_json("Cloudflare Access", req, CallKind::Read, Good::default()).await?;
    let set: JwkSet = serde_json::from_value(value)
        .map_err(|_| McpError::Internal("access certs were not a key set".to_string()))?;
    let mut keys = HashMap::new();
    for item in set.keys {
        if item.kty != "RSA" || item.kid.is_empty() {
            continue;
        }
        if let Ok(key) = rsa_key(&item.n, &item.e) {
            keys.insert(item.kid, key);
        }
    }
    if keys.is_empty() {
        return Err(McpError::Internal(
            "access certs contained no usable keys".to_string(),
        ));
    }
    Ok(keys)
}

fn rsa_key(n_b64: &str, e_b64: &str) -> Result<RsaPublicKey, ()> {
    let n = URL_SAFE_NO_PAD.decode(n_b64).map_err(|_| ())?;
    let e = URL_SAFE_NO_PAD.decode(e_b64).map_err(|_| ())?;
    RsaPublicKey::new(BigUint::from_bytes_be(&n), BigUint::from_bytes_be(&e)).map_err(|_| ())
}

fn decode_json<T: for<'de> Deserialize<'de>>(part: &str) -> Result<T, ()> {
    let bytes = URL_SAFE_NO_PAD.decode(part).map_err(|_| ())?;
    serde_json::from_slice(&bytes).map_err(|_| ())
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// True if a token names this audience. Used only to refuse, so the signature does not matter.
pub fn has_audience(token: &str, audience: &str) -> bool {
    if audience.is_empty() {
        return false;
    }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    let Ok(claims) = decode_json::<JwtClaims>(parts[1]) else {
        return false;
    };
    audience_contains(&claims.aud, audience)
}

fn audience_contains(aud: &serde_json::Value, want: &str) -> bool {
    match aud {
        serde_json::Value::String(one) => one == want,
        serde_json::Value::Array(many) => many.iter().any(|v| v.as_str() == Some(want)),
        _ => false,
    }
}

/// Sign a test token. Only for tests of this crate and of servers that use it.
pub fn sign_test_token(
    private: &rsa::RsaPrivateKey,
    kid: &str,
    claims: &serde_json::Value,
) -> String {
    use rsa::pkcs1v15::SigningKey;
    use rsa::signature::{SignatureEncoding, Signer};
    let header = serde_json::json!({"alg":"RS256","kid":kid,"typ":"JWT"});
    let h = URL_SAFE_NO_PAD.encode(header.to_string().as_bytes());
    let p = URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes());
    let signing = format!("{h}.{p}");
    let signer = SigningKey::<Sha256>::new(private.clone());
    let sig = signer.sign(signing.as_bytes());
    format!("{signing}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

/// A JWK set with one RSA key, for a fake Access certs server.
pub fn jwk_set(kid: &str, public: &RsaPublicKey) -> serde_json::Value {
    use rsa::traits::PublicKeyParts;
    serde_json::json!({
        "keys": [{
            "kid": kid,
            "kty": "RSA",
            "alg": "RS256",
            "n": URL_SAFE_NO_PAD.encode(public.n().to_bytes_be()),
            "e": URL_SAFE_NO_PAD.encode(public.e().to_bytes_be()),
        }]
    })
}
