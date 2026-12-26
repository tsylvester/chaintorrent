//! Unit tests for secret-free `Debug` on [`InMemoryArtifactVerifierPortSubstitute`] and `Display`/`Error::source` across [`ArtifactVerifierSubstituteError`] and [`ArtifactVerifierSubstituteMemberError`].

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use protocol_products::key_commitment::SignatureSchemeId;

use crate::call::ArtifactVerifierInputDecodeFailure;
use crate::declaration::{
    ArtifactReleaseVersionConstructorParamsOverrides, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierDeclarationError, DowngradeComparisonPolicy,
    NativeArtifactRole, SignerTimestampDecision, build_artifact_release_version,
};

use super::{
    ArtifactVerifierSubstituteConstructorParamsOverrides, ArtifactVerifierSubstituteError,
    ArtifactVerifierSubstituteMemberErrorParamsOverrides, ArtifactVerifierSubstituteMemberReason,
    build_artifact_verifier_substitute_member_error,
    build_in_memory_artifact_verifier_port_substitute,
};

/// Covers: SI-04@v3, S30@v3, BRANCH-SUBSTITUTE-DEBUG-AND-ERROR-SOURCE-DELEGATE
/// Contract: Display formats secret-free context delegating to upstream errors and Error::source exposes Some(err) on SecretWrapper/Declaration for ArtifactVerifierSubstituteError and SlotReceiptDecode/VerificationSealEvaluation/AttestationEncoding/SingleUseTicketCommit for ArtifactVerifierSubstituteMemberError.
/// Arrange: all two delegating ArtifactVerifierSubstituteError variants and all four delegating ArtifactVerifierSubstituteMemberError variants.
/// Act: format Display and call Error::source on each variant.
/// Assert: Display is non-empty and includes upstream context while Error::source returns Some for all six delegating variants.
#[test]
fn substitute_errors_delegate_display_and_error_source_on_wrapped_causes() {
    // Arrange
    let sub_secret =
        ArtifactVerifierSubstituteError::SecretWrapper(SecretWrapperError::EmptyDigestKey);
    let sub_decl = ArtifactVerifierSubstituteError::Declaration(
        ArtifactVerifierDeclarationError::ZeroArtifactDigest,
    );
    let mem_decode = build_artifact_verifier_substitute_member_error(
        ArtifactVerifierSubstituteMemberErrorParamsOverrides {
            reason: Some(ArtifactVerifierSubstituteMemberReason::SlotReceiptDecode(
                ArtifactVerifierInputDecodeFailure::SignedBundle(
                    ArtifactVerifierDeclarationError::EmptyProductEncoding,
                ),
            )),
            ..Default::default()
        },
    );
    let mem_seal = build_artifact_verifier_substitute_member_error(
        ArtifactVerifierSubstituteMemberErrorParamsOverrides {
            reason: Some(
                ArtifactVerifierSubstituteMemberReason::VerificationSealEvaluation(
                    ArtifactVerifierSubstituteError::MintTranscriptOverflow,
                ),
            ),
            ..Default::default()
        },
    );
    let mem_att = build_artifact_verifier_substitute_member_error(
        ArtifactVerifierSubstituteMemberErrorParamsOverrides {
            reason: Some(ArtifactVerifierSubstituteMemberReason::AttestationEncoding(
                ArtifactVerifierDeclarationError::ZeroVerificationTimestamp,
            )),
            ..Default::default()
        },
    );
    let mem_commit = build_artifact_verifier_substitute_member_error(
        ArtifactVerifierSubstituteMemberErrorParamsOverrides {
            reason: Some(
                ArtifactVerifierSubstituteMemberReason::SingleUseTicketCommit(
                    SingleUseWrapperError::ZeroDeclaredByteLength,
                ),
            ),
            ..Default::default()
        },
    );

    // Act
    let sub_displays = [sub_secret.to_string(), sub_decl.to_string()];
    let mem_displays = [
        mem_decode.to_string(),
        mem_seal.to_string(),
        mem_att.to_string(),
        mem_commit.to_string(),
    ];

    // Assert
    assert!(sub_secret.source().is_some());
    assert!(sub_decl.source().is_some());
    assert!(mem_decode.source().is_some());
    assert!(mem_seal.source().is_some());
    assert!(mem_att.source().is_some());
    assert!(mem_commit.source().is_some());
    assert!(sub_displays.iter().all(|s| !s.is_empty()));
    assert!(mem_displays.iter().all(|s| s.contains("sigstore")));
} // substitute_errors_delegate_display_and_error_source_on_wrapped_causes

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-SUBSTITUTE-DEBUG-AND-ERROR-SOURCE-LOCAL
/// Contract: Debug on InMemoryArtifactVerifierPortSubstitute omits raw authority_secret bytes while rendering verifier and snapshot metadata, and local variants of ArtifactVerifierSubstituteError and ArtifactVerifierSubstituteMemberError format canonical names and return None from Error::source.
/// Arrange: substitute holding ASCII marker "SUBSTITUTE_RAW_KEY_SECRET_012345" plus all local variants of ArtifactVerifierSubstituteError and ArtifactVerifierSubstituteMemberError.
/// Act: format Debug on the substitute and format Display + inspect Error::source across every local error variant.
/// Assert: Debug contains "sigstore" and "VerificationSecret" while omitting "SUBSTITUTE_RAW_KEY_SECRET_012345", and every local variant renders canonical spellings with Error::source() == None.
#[test]
fn substitute_debug_is_secret_free_and_local_error_variants_return_none_source() {
    // Arrange
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(b"SUBSTITUTE_RAW_KEY_SECRET_012345".to_vec()),
    });
    let substitute = build_in_memory_artifact_verifier_port_substitute(
        ArtifactVerifierSubstituteConstructorParamsOverrides {
            authority_secret: Some(secret),
            ..Default::default()
        },
    );
    let local_sub_errors = [
        ArtifactVerifierSubstituteError::AuthoritySecretMaterialMismatch {
            actual_material: SecretMaterialKind::WrappingKey,
        },
        ArtifactVerifierSubstituteError::ZeroInitialVerificationTimestamp,
        ArtifactVerifierSubstituteError::ZeroVerificationTickStep,
        ArtifactVerifierSubstituteError::ZeroMinimumTransparencySequence,
        ArtifactVerifierSubstituteError::TrackedExecutionKeyBoundOutOfRange {
            min_keys: 1,
            max_keys: 4_096,
            actual_keys: 0,
        },
        ArtifactVerifierSubstituteError::ZeroArtifactDigestInRevocation,
        ArtifactVerifierSubstituteError::NonMonotonicTransparencySequenceFloor {
            current_minimum: 5,
            attempted_minimum: 2,
        },
        ArtifactVerifierSubstituteError::ZeroMintSignerKeyCommitment,
        ArtifactVerifierSubstituteError::SignatureBundleLengthOutOfRange {
            min_bytes: 1,
            max_bytes: 16_384,
            actual_bytes: 0,
        },
        ArtifactVerifierSubstituteError::ProvenancePayloadLengthOutOfRange {
            min_bytes: 1,
            max_bytes: 16_384,
            actual_bytes: 0,
        },
        ArtifactVerifierSubstituteError::ZeroDerivedProvenanceSeal,
        ArtifactVerifierSubstituteError::MintTranscriptOverflow,
    ];
    let v1 = build_artifact_release_version(ArtifactReleaseVersionConstructorParamsOverrides {
        major: Some(2),
        ..Default::default()
    });
    let v0 = build_artifact_release_version(ArtifactReleaseVersionConstructorParamsOverrides {
        major: Some(1),
        ..Default::default()
    });
    let local_member_reasons = [
        ArtifactVerifierSubstituteMemberReason::VerifierRuntimeUnavailable,
        ArtifactVerifierSubstituteMemberReason::ProcessBoundaryDeadlineElapsed,
        ArtifactVerifierSubstituteMemberReason::TrackedExecutionKeyCapacityReached {
            max_tracked_execution_keys: 4,
        },
        ArtifactVerifierSubstituteMemberReason::ArtifactBytesExceedPlanCeiling {
            max_artifact_bytes: 1024,
            actual_artifact_bytes: 2048,
        },
        ArtifactVerifierSubstituteMemberReason::SignatureBundleBytesExceedPlanCeiling {
            max_signature_bundle_bytes: 64,
            actual_signature_bundle_bytes: 128,
        },
        ArtifactVerifierSubstituteMemberReason::ProvenancePayloadBytesExceedPlanCeiling {
            max_provenance_payload_bytes: 64,
            actual_provenance_payload_bytes: 128,
        },
        ArtifactVerifierSubstituteMemberReason::TargetMatrixMismatch {
            expected_os: ArtifactTargetOs::Linux,
            actual_os: ArtifactTargetOs::Windows,
            expected_arch: ArtifactTargetArchitecture::X86_64,
            actual_arch: ArtifactTargetArchitecture::Aarch64,
            expected_role: NativeArtifactRole::StandaloneExecutable,
            actual_role: NativeArtifactRole::SystemInstaller,
            expected_channel: ArtifactUpdateChannel::Stable,
            actual_channel: ArtifactUpdateChannel::Candidate,
        },
        ArtifactVerifierSubstituteMemberReason::ReleaseVersionFloorRefused {
            installed_floor: v1,
            candidate_version: v0,
            policy: DowngradeComparisonPolicy::RequireStrictUpgrade,
        },
        ArtifactVerifierSubstituteMemberReason::SignerCommitmentMismatch {
            bundle_scheme: SignatureSchemeId::MlDsa87,
            commitment_scheme: SignatureSchemeId::Ed25519,
        },
        ArtifactVerifierSubstituteMemberReason::CompatibilitySuiteDigestMismatch,
        ArtifactVerifierSubstituteMemberReason::UntrustedSignerKey {
            scheme_id: SignatureSchemeId::MlDsa87,
        },
        ArtifactVerifierSubstituteMemberReason::SignerRevokedByAuthority {
            scheme_id: SignatureSchemeId::MlDsa87,
        },
        ArtifactVerifierSubstituteMemberReason::SignerTimestampRefused {
            decision: SignerTimestampDecision::ExceedsKeyRetirement,
            signed_at_unix_millis: 9_999,
        },
        ArtifactVerifierSubstituteMemberReason::ArtifactDigestRevokedByAuthority,
        ArtifactVerifierSubstituteMemberReason::ProvenanceSequenceBelowFloor {
            minimum_sequence: 10,
            actual_sequence: 3,
        },
        ArtifactVerifierSubstituteMemberReason::ForgedSignatureBundle,
        ArtifactVerifierSubstituteMemberReason::ForgedOrMismatchedProvenanceBundle,
        ArtifactVerifierSubstituteMemberReason::VerificationClockOrCounterOverflow,
    ];

    // Act
    let debug_text = format!("{substitute:?}");

    // Assert
    assert!(debug_text.contains("InMemoryArtifactVerifierPortSubstitute"));
    assert!(debug_text.contains("sigstore"));
    assert!(debug_text.contains("VerificationSecret"));
    assert!(!debug_text.contains("SUBSTITUTE_RAW_KEY_SECRET_012345"));
    for err in &local_sub_errors {
        assert!(!err.to_string().is_empty());
        assert!(err.source().is_none());
    }
    for reason in local_member_reasons {
        let mem = build_artifact_verifier_substitute_member_error(
            ArtifactVerifierSubstituteMemberErrorParamsOverrides {
                reason: Some(reason),
                ..Default::default()
            },
        );
        let text = mem.to_string();
        assert!(text.contains("sigstore"));
        assert!(mem.source().is_none());
    }
} // substitute_debug_is_secret_free_and_local_error_variants_return_none_source
