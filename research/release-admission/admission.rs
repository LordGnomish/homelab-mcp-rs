//! Pure release-admission policy.
//!
//! Trust boundary:
//! - `ArtifactReceipt` is parsed upstream as exactly eight normalized, bounded
//!   fields. Provenance claims in a receipt must never be used as evidence.
//! - `ExpectedRelease` is independently authenticated by the caller.
//! - `Evidence` contains externally verified facts, not signatures or proofs
//!   verified by this module. Every fact is bound to `Evidence::release`.
//! - `AdmissionState::already_applied_for_this_identity` refers to the exact
//!   candidate release identity.
//!
//! This module performs no I/O, cryptography, deployment, or state mutation.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactReceipt {
    pub schema: u32,
    pub source_commit: String,
    pub run_id: u64,
    pub run_attempt: u64,
    pub service: String,
    pub image_id: String,
    pub archive_sha256: String,
    pub sbom_sha256: String,
}

/// The seven values that identify the release contents and invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseIdentity {
    pub source_commit: String,
    pub run_id: u64,
    pub run_attempt: u64,
    pub service: String,
    pub image_id: String,
    pub archive_sha256: String,
    pub sbom_sha256: String,
}

/// Must be supplied through an independently authenticated channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedRelease {
    pub release: ReleaseIdentity,
}

/// Source-integrity facts, deliberately separate from deployment readiness.
/// All booleans default to false.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourceIntegrityEvidence {
    pub trusted_signer_verified: bool,
    pub trusted_repository_verified: bool,
    pub trusted_workflow_verified: bool,
    pub trusted_source_verified: bool,

    /// The exact required scan and test gate passed for this release.
    pub exact_scan_and_test_gate_verified: bool,

    /// The exact candidate artifact bytes and both digests were verified.
    pub exact_artifact_bytes_verified: bool,
}

/// Deployment facts, independently verified and bound to `Evidence::release`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeploymentEvidence {
    pub non_root_verified: bool,
    pub independent_backup_verified: bool,
    pub rollback_target_verified: bool,
    pub rollback_health_evidence_verified: bool,

    /// Explicit owner authorization for this exact release identity.
    pub explicit_owner_authorized: bool,

    pub private_runner_verified: bool,
    pub production_trust_separation_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    /// All contained evidence is asserted against this identity.
    pub release: ReleaseIdentity,
    pub source: SourceIntegrityEvidence,
    pub deployment: DeploymentEvidence,
}

impl Evidence {
    /// Fail-closed evidence: every verification flag is false.
    pub fn unverified(release: ReleaseIdentity) -> Self {
        Self {
            release,
            source: SourceIntegrityEvidence::default(),
            deployment: DeploymentEvidence::default(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdmissionState {
    pub already_applied_for_this_identity: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    UnsupportedSchema,
    InvalidReceipt,

    SourceCommitMismatch,
    RunIdMismatch,
    RunAttemptMismatch,
    ServiceMismatch,
    ImageIdMismatch,
    ArchiveDigestMismatch,
    SbomDigestMismatch,

    MissingEvidence,
    EvidenceReleaseMismatch,
    AlreadyApplied,

    TrustedSignerNotVerified,
    TrustedRepositoryNotVerified,
    TrustedWorkflowNotVerified,
    TrustedSourceNotVerified,
    ExactScanAndTestGateNotVerified,
    ExactArtifactBytesNotVerified,

    NonRootNotVerified,
    IndependentBackupNotVerified,
    RollbackTargetNotVerified,
    RollbackHealthNotVerified,
    OwnerAuthorizationMissing,
    PrivateRunnerNotVerified,
    ProductionTrustSeparationNotVerified,
}

/// An admission result only; it is not a deployment capability or command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Admit,
    Deny(Reason),
}

/// Evaluates policy without side effects.
///
/// Denial ordering is fixed:
/// 1. Receipt shape and expected-identity binding.
/// 2. Evidence presence and evidence-to-release binding.
/// 3. Replay/already-applied guard.
/// 4. Source integrity.
/// 5. Deployment readiness.
#[must_use]
pub fn evaluate(
    receipt: &ArtifactReceipt,
    expected: &ExpectedRelease,
    evidence: Option<&Evidence>,
    state: &AdmissionState,
) -> Decision {
    if receipt.schema != 1 {
        return Decision::Deny(Reason::UnsupportedSchema);
    }

    // Defense in depth; the upstream typed parser normally guarantees these.
    if !valid_receipt_shape(receipt) {
        return Decision::Deny(Reason::InvalidReceipt);
    }

    let candidate = receipt_identity(receipt);

    if let Some(reason) = identity_mismatch(&candidate, &expected.release) {
        return Decision::Deny(reason);
    }

    let evidence = match evidence {
        Some(evidence) => evidence,
        None => return Decision::Deny(Reason::MissingEvidence),
    };

    // Transitively binds provenance, artifact verification, health evidence,
    // and owner authorization to the same candidate and expected identity.
    if evidence.release != expected.release {
        return Decision::Deny(Reason::EvidenceReleaseMismatch);
    }

    // In particular, replay cannot turn into another apply operation.
    if state.already_applied_for_this_identity {
        return Decision::Deny(Reason::AlreadyApplied);
    }

    if let Some(reason) = source_integrity_denial(&evidence.source) {
        return Decision::Deny(reason);
    }

    if let Some(reason) = deployment_readiness_denial(&evidence.deployment) {
        return Decision::Deny(reason);
    }

    Decision::Admit
}

fn receipt_identity(receipt: &ArtifactReceipt) -> ReleaseIdentity {
    ReleaseIdentity {
        source_commit: receipt.source_commit.clone(),
        run_id: receipt.run_id,
        run_attempt: receipt.run_attempt,
        service: receipt.service.clone(),
        image_id: receipt.image_id.clone(),
        archive_sha256: receipt.archive_sha256.clone(),
        sbom_sha256: receipt.sbom_sha256.clone(),
    }
}

fn identity_mismatch(candidate: &ReleaseIdentity, expected: &ReleaseIdentity) -> Option<Reason> {
    if candidate.source_commit != expected.source_commit {
        Some(Reason::SourceCommitMismatch)
    } else if candidate.run_id != expected.run_id {
        Some(Reason::RunIdMismatch)
    } else if candidate.run_attempt != expected.run_attempt {
        Some(Reason::RunAttemptMismatch)
    } else if candidate.service != expected.service {
        Some(Reason::ServiceMismatch)
    } else if candidate.image_id != expected.image_id {
        Some(Reason::ImageIdMismatch)
    } else if candidate.archive_sha256 != expected.archive_sha256 {
        Some(Reason::ArchiveDigestMismatch)
    } else if candidate.sbom_sha256 != expected.sbom_sha256 {
        Some(Reason::SbomDigestMismatch)
    } else {
        None
    }
}

fn source_integrity_denial(evidence: &SourceIntegrityEvidence) -> Option<Reason> {
    if !evidence.trusted_signer_verified {
        Some(Reason::TrustedSignerNotVerified)
    } else if !evidence.trusted_repository_verified {
        Some(Reason::TrustedRepositoryNotVerified)
    } else if !evidence.trusted_workflow_verified {
        Some(Reason::TrustedWorkflowNotVerified)
    } else if !evidence.trusted_source_verified {
        Some(Reason::TrustedSourceNotVerified)
    } else if !evidence.exact_scan_and_test_gate_verified {
        Some(Reason::ExactScanAndTestGateNotVerified)
    } else if !evidence.exact_artifact_bytes_verified {
        Some(Reason::ExactArtifactBytesNotVerified)
    } else {
        None
    }
}

fn deployment_readiness_denial(evidence: &DeploymentEvidence) -> Option<Reason> {
    if !evidence.non_root_verified {
        Some(Reason::NonRootNotVerified)
    } else if !evidence.independent_backup_verified {
        Some(Reason::IndependentBackupNotVerified)
    } else if !evidence.rollback_target_verified {
        Some(Reason::RollbackTargetNotVerified)
    } else if !evidence.rollback_health_evidence_verified {
        Some(Reason::RollbackHealthNotVerified)
    } else if !evidence.explicit_owner_authorized {
        Some(Reason::OwnerAuthorizationMissing)
    } else if !evidence.private_runner_verified {
        Some(Reason::PrivateRunnerNotVerified)
    } else if !evidence.production_trust_separation_verified {
        Some(Reason::ProductionTrustSeparationNotVerified)
    } else {
        None
    }
}

fn valid_receipt_shape(receipt: &ArtifactReceipt) -> bool {
    receipt.run_id > 0
        && receipt.run_attempt > 0
        && valid_service(&receipt.service)
        && is_lower_hex(&receipt.source_commit, 40)
        && valid_image_id(&receipt.image_id)
        && is_lower_hex(&receipt.archive_sha256, 64)
        && is_lower_hex(&receipt.sbom_sha256, 64)
}

fn valid_service(value: &str) -> bool {
    let b = value.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b.first().is_some_and(|c| c.is_ascii_lowercase())
        && b.last().is_some_and(|c| c.is_ascii_alphanumeric())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn valid_image_id(value: &str) -> bool {
    match value.strip_prefix("sha256:") {
        Some(digest) => is_lower_hex(digest, 64),
        None => false,
    }
}

fn is_lower_hex(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex64(character: char) -> String {
        character.to_string().repeat(64)
    }

    fn identity() -> ReleaseIdentity {
        ReleaseIdentity {
            source_commit: "a".repeat(40),
            run_id: 42,
            run_attempt: 3,
            service: "example-service".to_owned(),
            image_id: format!("sha256:{}", hex64('b')),
            archive_sha256: hex64('c'),
            sbom_sha256: hex64('d'),
        }
    }

    fn receipt() -> ArtifactReceipt {
        let id = identity();
        ArtifactReceipt {
            schema: 1,
            source_commit: id.source_commit,
            run_id: id.run_id,
            run_attempt: id.run_attempt,
            service: id.service,
            image_id: id.image_id,
            archive_sha256: id.archive_sha256,
            sbom_sha256: id.sbom_sha256,
        }
    }

    fn expected() -> ExpectedRelease {
        ExpectedRelease {
            release: identity(),
        }
    }

    fn good_evidence() -> Evidence {
        Evidence {
            release: identity(),
            source: SourceIntegrityEvidence {
                trusted_signer_verified: true,
                trusted_repository_verified: true,
                trusted_workflow_verified: true,
                trusted_source_verified: true,
                exact_scan_and_test_gate_verified: true,
                exact_artifact_bytes_verified: true,
            },
            deployment: DeploymentEvidence {
                non_root_verified: true,
                independent_backup_verified: true,
                rollback_target_verified: true,
                rollback_health_evidence_verified: true,
                explicit_owner_authorized: true,
                private_runner_verified: true,
                production_trust_separation_verified: true,
            },
        }
    }

    fn decide(receipt: &ArtifactReceipt, evidence: &Evidence) -> Decision {
        evaluate(
            receipt,
            &expected(),
            Some(evidence),
            &AdmissionState::default(),
        )
    }

    #[track_caller]
    fn assert_deny(decision: Decision, reason: Reason) {
        assert_eq!(decision, Decision::Deny(reason));
    }

    #[test]
    fn complete_matching_release_is_admitted() {
        assert_eq!(decide(&receipt(), &good_evidence()), Decision::Admit);
    }

    #[test]
    fn wrong_commit_is_denied_with_all_flags_true() {
        let mut receipt = receipt();
        receipt.source_commit = "f".repeat(40);
        assert_deny(
            decide(&receipt, &good_evidence()),
            Reason::SourceCommitMismatch,
        );
    }

    #[test]
    fn wrong_run_is_denied_with_all_flags_true() {
        let mut receipt = receipt();
        receipt.run_id += 1;
        assert_deny(decide(&receipt, &good_evidence()), Reason::RunIdMismatch);
    }

    #[test]
    fn wrong_attempt_is_denied_with_all_flags_true() {
        let mut receipt = receipt();
        receipt.run_attempt += 1;
        assert_deny(
            decide(&receipt, &good_evidence()),
            Reason::RunAttemptMismatch,
        );
    }

    #[test]
    fn wrong_service_is_denied_with_all_flags_true() {
        let mut receipt = receipt();
        receipt.service = "other-service".to_owned();
        assert_deny(decide(&receipt, &good_evidence()), Reason::ServiceMismatch);
    }

    #[test]
    fn wrong_image_digest_is_denied_with_all_flags_true() {
        let mut receipt = receipt();
        receipt.image_id = format!("sha256:{}", hex64('f'));
        assert_deny(decide(&receipt, &good_evidence()), Reason::ImageIdMismatch);
    }

    #[test]
    fn wrong_archive_digest_is_denied_with_all_flags_true() {
        let mut receipt = receipt();
        receipt.archive_sha256 = hex64('f');
        assert_deny(
            decide(&receipt, &good_evidence()),
            Reason::ArchiveDigestMismatch,
        );
    }

    #[test]
    fn wrong_sbom_digest_is_denied_with_all_flags_true() {
        let mut receipt = receipt();
        receipt.sbom_sha256 = hex64('f');
        assert_deny(
            decide(&receipt, &good_evidence()),
            Reason::SbomDigestMismatch,
        );
    }

    #[test]
    fn unsupported_schema_is_denied() {
        let mut receipt = receipt();
        receipt.schema = 2;
        assert_deny(
            decide(&receipt, &good_evidence()),
            Reason::UnsupportedSchema,
        );
    }

    #[test]
    fn nonpositive_run_is_denied() {
        let mut receipt = receipt();
        receipt.run_id = 0;
        assert_deny(decide(&receipt, &good_evidence()), Reason::InvalidReceipt);
    }

    #[test]
    fn missing_evidence_is_denied() {
        assert_deny(
            evaluate(&receipt(), &expected(), None, &AdmissionState::default()),
            Reason::MissingEvidence,
        );
    }

    #[test]
    fn unverified_evidence_fails_closed() {
        let evidence = Evidence::unverified(identity());
        assert_deny(
            decide(&receipt(), &evidence),
            Reason::TrustedSignerNotVerified,
        );
    }

    #[test]
    fn evidence_for_another_release_is_denied() {
        let mut evidence = good_evidence();
        evidence.release.run_id += 1;
        assert_deny(
            decide(&receipt(), &evidence),
            Reason::EvidenceReleaseMismatch,
        );
    }

    #[test]
    fn missing_trusted_signer_provenance_is_denied() {
        let mut evidence = good_evidence();
        evidence.source.trusted_signer_verified = false;
        assert_deny(
            decide(&receipt(), &evidence),
            Reason::TrustedSignerNotVerified,
        );
    }

    #[test]
    fn missing_trusted_repository_provenance_is_denied() {
        let mut evidence = good_evidence();
        evidence.source.trusted_repository_verified = false;
        assert_deny(
            decide(&receipt(), &evidence),
            Reason::TrustedRepositoryNotVerified,
        );
    }

    #[test]
    fn missing_trusted_workflow_provenance_is_denied() {
        let mut evidence = good_evidence();
        evidence.source.trusted_workflow_verified = false;
        assert_deny(
            decide(&receipt(), &evidence),
            Reason::TrustedWorkflowNotVerified,
        );
    }

    #[test]
    fn missing_trusted_source_provenance_is_denied() {
        let mut evidence = good_evidence();
        evidence.source.trusted_source_verified = false;
        assert_deny(
            decide(&receipt(), &evidence),
            Reason::TrustedSourceNotVerified,
        );
    }

    #[test]
    fn missing_exact_scan_and_test_gate_is_denied() {
        let mut evidence = good_evidence();
        evidence.source.exact_scan_and_test_gate_verified = false;
        assert_deny(
            decide(&receipt(), &evidence),
            Reason::ExactScanAndTestGateNotVerified,
        );
    }

    #[test]
    fn unverified_exact_artifact_bytes_are_denied() {
        let mut evidence = good_evidence();
        evidence.source.exact_artifact_bytes_verified = false;
        assert_deny(
            decide(&receipt(), &evidence),
            Reason::ExactArtifactBytesNotVerified,
        );
    }

    #[test]
    fn missing_nonroot_verification_is_denied() {
        let mut evidence = good_evidence();
        evidence.deployment.non_root_verified = false;
        assert_deny(decide(&receipt(), &evidence), Reason::NonRootNotVerified);
    }

    #[test]
    fn missing_independent_backup_is_denied() {
        let mut evidence = good_evidence();
        evidence.deployment.independent_backup_verified = false;
        assert_deny(
            decide(&receipt(), &evidence),
            Reason::IndependentBackupNotVerified,
        );
    }

    #[test]
    fn missing_rollback_target_is_denied() {
        let mut evidence = good_evidence();
        evidence.deployment.rollback_target_verified = false;
        assert_deny(
            decide(&receipt(), &evidence),
            Reason::RollbackTargetNotVerified,
        );
    }

    #[test]
    fn missing_rollback_health_evidence_is_denied() {
        let mut evidence = good_evidence();
        evidence.deployment.rollback_health_evidence_verified = false;
        assert_deny(
            decide(&receipt(), &evidence),
            Reason::RollbackHealthNotVerified,
        );
    }

    #[test]
    fn missing_owner_approval_is_denied() {
        let mut evidence = good_evidence();
        evidence.deployment.explicit_owner_authorized = false;
        assert_deny(
            decide(&receipt(), &evidence),
            Reason::OwnerAuthorizationMissing,
        );
    }

    #[test]
    fn missing_private_runner_verification_is_denied() {
        let mut evidence = good_evidence();
        evidence.deployment.private_runner_verified = false;
        assert_deny(
            decide(&receipt(), &evidence),
            Reason::PrivateRunnerNotVerified,
        );
    }

    #[test]
    fn missing_production_trust_separation_is_denied() {
        let mut evidence = good_evidence();
        evidence.deployment.production_trust_separation_verified = false;
        assert_deny(
            decide(&receipt(), &evidence),
            Reason::ProductionTrustSeparationNotVerified,
        );
    }

    #[test]
    fn already_applied_is_denied_without_state_changes() {
        let state = AdmissionState {
            already_applied_for_this_identity: true,
        };
        let original_state = state.clone();

        let first = evaluate(&receipt(), &expected(), Some(&good_evidence()), &state);
        let second = evaluate(&receipt(), &expected(), Some(&good_evidence()), &state);

        assert_deny(first, Reason::AlreadyApplied);
        assert_eq!(first, second);
        assert_eq!(state, original_state);
    }

    #[test]
    fn identity_failure_precedes_evidence_failures() {
        let mut receipt = receipt();
        receipt.service = "tampered".to_owned();
        let evidence = Evidence::unverified(identity());

        assert_deny(decide(&receipt, &evidence), Reason::ServiceMismatch);
    }

    #[test]
    fn source_integrity_failure_precedes_deployment_failure() {
        let mut evidence = good_evidence();
        evidence.source.trusted_signer_verified = false;
        evidence.deployment.explicit_owner_authorized = false;

        assert_deny(
            decide(&receipt(), &evidence),
            Reason::TrustedSignerNotVerified,
        );
    }

    #[test]
    fn replay_guard_precedes_deployment_readiness() {
        let mut evidence = good_evidence();
        evidence.deployment.rollback_target_verified = false;

        assert_deny(
            evaluate(
                &receipt(),
                &expected(),
                Some(&evidence),
                &AdmissionState {
                    already_applied_for_this_identity: true,
                },
            ),
            Reason::AlreadyApplied,
        );
    }

    #[test]
    fn rejects_invalid_service_even_if_all_three_descriptors_agree() {
        for name in [
            "",
            "-example",
            "example-",
            "../example",
            "EXAMPLE",
            "a b",
            "a/b",
            "\u{1f9ea}",
        ] {
            let mut r = receipt();
            let mut x = expected();
            let mut e = good_evidence();
            r.service = name.to_owned();
            x.release.service = name.to_owned();
            e.release.service = name.to_owned();
            assert_deny(
                evaluate(&r, &x, Some(&e), &AdmissionState::default()),
                Reason::InvalidReceipt,
            );
        }
    }

    #[test]
    fn zero_attempt_is_invalid() {
        let mut r = receipt();
        r.run_attempt = 0;
        assert_deny(decide(&r, &good_evidence()), Reason::InvalidReceipt);
    }

    #[test]
    fn all_8192_evidence_combinations_fail_unless_every_bit_is_true() {
        for bits in 0u16..8192 {
            let yes = |n: u32| bits & (1u16 << n) != 0;
            let evidence = Evidence {
                release: identity(),
                source: SourceIntegrityEvidence {
                    trusted_signer_verified: yes(0),
                    trusted_repository_verified: yes(1),
                    trusted_workflow_verified: yes(2),
                    trusted_source_verified: yes(3),
                    exact_scan_and_test_gate_verified: yes(4),
                    exact_artifact_bytes_verified: yes(5),
                },
                deployment: DeploymentEvidence {
                    non_root_verified: yes(6),
                    independent_backup_verified: yes(7),
                    rollback_target_verified: yes(8),
                    rollback_health_evidence_verified: yes(9),
                    explicit_owner_authorized: yes(10),
                    private_runner_verified: yes(11),
                    production_trust_separation_verified: yes(12),
                },
            };
            assert_eq!(
                decide(&receipt(), &evidence) == Decision::Admit,
                bits == 8191
            );
        }
    }
}
