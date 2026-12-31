use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
#[allow(deprecated)]
fn crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::McpError;

/// Normalize a SHA-256 certificate fingerprint string (e.g. "AA:BB:...", "sha256:...", or 64-char hex)
/// into its raw 32-byte digest.
pub fn normalize_sha256_fingerprint(raw: &str) -> Result<[u8; 32], McpError> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed);
    let cleaned: String = stripped
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();

    if cleaned.len() != 64 || !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(McpError::Config(
            "TLS SHA-256 fingerprint must be exactly 64 hex characters (colons optional)"
                .to_string(),
        ));
    }

    let bytes = hex::decode(&cleaned)
        .map_err(|_| McpError::Config("Invalid hex in TLS SHA-256 fingerprint".to_string()))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Custom rustls `ServerCertVerifier` that pins the peer leaf certificate by exact SHA-256 digest.
/// This allows secure connections to self-signed homelab appliances (Proxmox VE, UniFi Gateways)
/// without disabling TLS verification.
#[derive(Debug)]
pub struct PinnedCertVerifier {
    expected_sha256: Vec<[u8; 32]>,
    supported_algs: WebPkiSupportedAlgorithms,
}

impl PinnedCertVerifier {
    pub fn new(expected_sha256: [u8; 32]) -> Self {
        Self::any(vec![expected_sha256])
    }

    /// The leaf matches if its digest is one of these.
    pub fn any(expected_sha256: Vec<[u8; 32]>) -> Self {
        Self {
            expected_sha256,
            supported_algs: crypto_provider().signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let digest = Sha256::digest(end_entity.as_ref());
        let mut matches = false;
        for expected in &self.expected_sha256 {
            matches |= bool::from(digest.as_slice().ct_eq(expected));
        }
        if matches {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(RustlsError::InvalidCertificate(CertificateError::Other(
                rustls::OtherError(Arc::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "peer leaf certificate SHA-256 fingerprint does not match pinned digest",
                ))),
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.supported_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

/// Build a hardened `reqwest::Client` with optional SHA-256 leaf certificate pinning.
pub fn build_http_client(
    tls_fingerprint: Option<&str>,
    timeout_secs: u64,
) -> Result<reqwest::Client, McpError> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        // Shorter, so for a device that is switched off it is certain that nothing was sent.
        .connect_timeout(Duration::from_secs(timeout_secs) / 2)
        .redirect(reqwest::redirect::Policy::none());

    if let Some(fp_raw) = tls_fingerprint.map(str::trim).filter(|s| !s.is_empty()) {
        let expected = normalize_sha256_fingerprint(fp_raw)?;
        let verifier = Arc::new(PinnedCertVerifier::new(expected));
        let tls_config = ClientConfig::builder_with_provider(Arc::new(crypto_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| McpError::Config(format!("TLS protocol init failed: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        builder = builder.use_preconfigured_tls(tls_config);
    }

    builder
        .build()
        .map_err(|e| McpError::Config(format!("Failed to build HTTP client: {e}")))
}
