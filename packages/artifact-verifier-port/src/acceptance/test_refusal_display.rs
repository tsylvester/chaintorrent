//! Unit tests for secret-free `Display` and `std::error::Error::source` across all eighteen [`super::ArtifactVerifierCompositionRefusalReason`] variants.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind,
    SingleUseFormDescriptor, SingleUsePayloadKind,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::declaration::{
    ArtifactProvenanceFormDescriptor, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierCrossSlotRelation, ArtifactVerifierIdentifier,
    NativeArtifactRole, RotationAnchorRequirement, SignedArtifactBundleFormDescriptor,
    SingleUseTicketRequirement, VerifiedArtifactAttestationFormDescriptor,
};

use super::{
    ArtifactVerifierCompositionRefusalConstructorParamsOverrides,
    ArtifactVerifierCompositionRefusalReason, build_artifact_verifier_composition_refusal,
};

/// Covers: IC-05, SI-04, IC-02, XA-08, S30, BRANCH-REFUSAL-DISPLAY-AND-SOURCE-SECRET-FREE
/// Contract: Display on ArtifactVerifierCompositionRefusal renders verifier.name() and canonical descriptor spellings without Debug formatting, and Error::source returns None across all eighteen variants.
/// Arrange: table covering all eighteen ArtifactVerifierCompositionRefusalReason variants including Some/None optional forms and secret/public SingleUseFormDescriptor cases.
/// Act: format each refusal via Display and inspect std::error::Error::source.
/// Assert: Display contains every expected canonical token, omits Debug struct syntax, and Error::source returns None.
#[test]
fn refusal_display_is_secret_free_and_source_is_none_across_all_eighteen_variants() {
    // Arrange
    let public_ticket = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 0,
    };
    let secret_ticket = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 32,
        },
    };
    let cases: [(
        &str,
        ArtifactVerifierIdentifier,
        ArtifactVerifierCompositionRefusalReason,
        &[&str],
    ); 21] = [
        (
            "disallowed_execution_scope",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactVerifierCompositionRefusalReason::DisallowedExecutionScope {
                execution_scope: IdempotencyScopeKind::SagaRun,
            },
            &["sigstore", "saga_run"],
        ),
        (
            "unsupported_target_os",
            ArtifactVerifierIdentifier::Authenticode,
            ArtifactVerifierCompositionRefusalReason::UnsupportedTargetOs {
                target_os: ArtifactTargetOs::Linux,
            },
            &["authenticode", "linux"],
        ),
        (
            "unsupported_target_architecture",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactVerifierCompositionRefusalReason::UnsupportedTargetArchitecture {
                target_arch: ArtifactTargetArchitecture::Aarch64,
            },
            &["sigstore", "aarch64"],
        ),
        (
            "unsupported_artifact_role",
            ArtifactVerifierIdentifier::AppleNotarization,
            ArtifactVerifierCompositionRefusalReason::UnsupportedArtifactRole {
                artifact_role: NativeArtifactRole::SystemInstaller,
            },
            &["apple_notarization", "system_installer"],
        ),
        (
            "unsupported_update_channel",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactVerifierCompositionRefusalReason::UnsupportedUpdateChannel {
                update_channel: ArtifactUpdateChannel::Rehearsal,
            },
            &["sigstore", "rehearsal"],
        ),
        (
            "missing_required_cross_slot_relation",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactVerifierCompositionRefusalReason::MissingRequiredCrossSlotRelation {
                missing_relation:
                    ArtifactVerifierCrossSlotRelation::ProvenanceMatchesBundleDigestAndForm,
            },
            &["sigstore", "provenance_matches_bundle_digest_and_form"],
        ),
        (
            "unaccepted_bundle_form",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactVerifierCompositionRefusalReason::UnacceptedBundleForm {
                bundle_form: SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
                target_os: ArtifactTargetOs::Linux,
            },
            &["sigstore", "signed_bundle_authenticode_binary", "linux"],
        ),
        (
            "unaccepted_or_incompatible_provenance_form",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactVerifierCompositionRefusalReason::UnacceptedOrIncompatibleProvenanceForm {
                bundle_form: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
                provenance_form: ArtifactProvenanceFormDescriptor::StapledNotarizationReceipt,
            },
            &[
                "sigstore",
                "signed_bundle_sigstore_cosign",
                "provenance_stapled_notarization_receipt",
            ],
        ),
        (
            "unaccepted_signer_commitment_form",
            ArtifactVerifierIdentifier::Authenticode,
            ArtifactVerifierCompositionRefusalReason::UnacceptedSignerCommitmentForm {
                signer_commitment_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            },
            &["authenticode", "handshake_key_commitment_launch_stage"],
        ),
        (
            "no_admitted_trusted_signer",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactVerifierCompositionRefusalReason::NoAdmittedTrustedSignerForCommitmentForm {
                signer_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            },
            &["sigstore", "handshake_key_commitment_pq_or_hybrid"],
        ),
        (
            "rotation_anchor_policy_mismatch_none",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactVerifierCompositionRefusalReason::RotationAnchorPolicyMismatch {
                policy: RotationAnchorRequirement::RequireInitialOrRotatedMlDsa87,
                actual_form: None,
            },
            &["sigstore", "require_initial_or_rotated_ml_dsa_87", "none"],
        ),
        (
            "rotation_anchor_policy_mismatch_some",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactVerifierCompositionRefusalReason::RotationAnchorPolicyMismatch {
                policy: RotationAnchorRequirement::RequireRotationGuardedMlDsa87,
                actual_form: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
            },
            &[
                "sigstore",
                "require_rotation_guarded_ml_dsa_87",
                "pq_key_commitment_initial_ml_dsa_87",
            ],
        ),
        (
            "unaccepted_rotation_anchor_form",
            ArtifactVerifierIdentifier::AppleNotarization,
            ArtifactVerifierCompositionRefusalReason::UnacceptedRotationAnchorForm {
                anchor_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            },
            &[
                "apple_notarization",
                "pq_key_commitment_rotation_guarded_ml_dsa_87",
            ],
        ),
        (
            "single_use_ticket_policy_mismatch_none",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactVerifierCompositionRefusalReason::SingleUseTicketPolicyMismatch {
                policy: SingleUseTicketRequirement::RequirePresenceConfirmationNonce,
                actual_form: None,
            },
            &["sigstore", "require_presence_confirmation_nonce", "none"],
        ),
        (
            "single_use_ticket_policy_mismatch_some",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactVerifierCompositionRefusalReason::SingleUseTicketPolicyMismatch {
                policy: SingleUseTicketRequirement::RequirePresenceConfirmationNonce,
                actual_form: Some(secret_ticket),
            },
            &[
                "sigstore",
                "require_presence_confirmation_nonce",
                "unscoped:verification_secret:memory_only:32B",
            ],
        ),
        (
            "out_of_bounds_single_use_ticket_public",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactVerifierCompositionRefusalReason::OutOfBoundsSingleUseTicketForm {
                ticket_form: public_ticket,
                min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
            },
            &[
                "sigstore",
                "unscoped:public:presence_confirmation_nonce:0B",
                "1..=8388608",
            ],
        ),
        (
            "out_of_bounds_single_use_ticket_secret",
            ArtifactVerifierIdentifier::Authenticode,
            ArtifactVerifierCompositionRefusalReason::OutOfBoundsSingleUseTicketForm {
                ticket_form: secret_ticket,
                min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
            },
            &[
                "authenticode",
                "unscoped:verification_secret:memory_only:32B",
                "1..=8388608",
            ],
        ),
        (
            "unaccepted_single_use_payload_kind",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactVerifierCompositionRefusalReason::UnacceptedSingleUsePayloadKind {
                payload_kind: SingleUsePayloadKind::Secret,
            },
            &["sigstore", "secret"],
        ),
        (
            "zero_dag_provenance_digest",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactVerifierCompositionRefusalReason::ZeroDagProvenanceDigest {
                relation: ArtifactVerifierCrossSlotRelation::ProvenanceMatchesBundleDigestAndForm,
            },
            &["sigstore", "provenance_matches_bundle_digest_and_form"],
        ),
        (
            "dag_provenance_lineage_mismatch",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactVerifierCompositionRefusalReason::DagProvenanceLineageMismatch {
                relation: ArtifactVerifierCrossSlotRelation::BundleSignerMatchesHandshakeCommitment,
            },
            &["sigstore", "bundle_signer_matches_handshake_commitment"],
        ),
        (
            "unemitted_output_attestation_form",
            ArtifactVerifierIdentifier::AppleNotarization,
            ArtifactVerifierCompositionRefusalReason::UnemittedOutputAttestationForm {
                expected_attestation_form:
                    VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover,
                artifact_role: NativeArtifactRole::AtomicUpdatePackage,
            },
            &[
                "apple_notarization",
                "verified_artifact_atomic_upgrade_cutover",
                "atomic_update_package",
            ],
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, verifier, reason, expected_tokens)| {
            let refusal = build_artifact_verifier_composition_refusal(
                ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
                    verifier: Some(verifier),
                    reason: Some(reason),
                },
            );
            let rendered = refusal.to_string();
            let source_is_none = refusal.source().is_none();
            (case_name, expected_tokens, rendered, source_is_none)
        })
        .collect();

    // Assert
    for (case_name, expected_tokens, rendered, source_is_none) in results {
        for token in expected_tokens {
            assert!(
                rendered.contains(token),
                "{case_name}: Display '{rendered}' missing expected token '{token}'"
            );
        }
        assert!(
            !rendered.contains(" {"),
            "{case_name}: Display '{rendered}' must not use Debug struct formatting"
        );
        assert!(
            source_is_none,
            "{case_name}: Error::source must return None"
        );
    }
} // refusal_display_is_secret_free_and_source_is_none_across_all_eighteen_variants
