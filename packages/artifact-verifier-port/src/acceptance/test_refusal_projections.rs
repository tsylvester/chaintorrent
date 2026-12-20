//! Unit tests for `failed_slot` and `violated_relation` projections on [`super::ArtifactVerifierCompositionRefusalReason`] and [`super::ArtifactVerifierCompositionRefusal`].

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
    ArtifactVerifierInputSlot, NativeArtifactRole, RotationAnchorRequirement,
    SignedArtifactBundleFormDescriptor, SingleUseTicketRequirement,
    VerifiedArtifactAttestationFormDescriptor,
};

use super::{
    ArtifactVerifierCompositionRefusalConstructorParamsOverrides,
    ArtifactVerifierCompositionRefusalReason, build_artifact_verifier_composition_refusal,
};

/// Covers: IC-05, BRANCH-REFUSAL-SLOT-PROJECTION-INPUT-SLOT
/// Contract: ArtifactVerifierCompositionRefusal::new wraps slot-attributable refusal reasons and projects verifier(), reason(), and exact Some(ArtifactVerifierInputSlot) from failed_slot().
/// Arrange: table of all eleven slot-attributable ArtifactVerifierCompositionRefusalReason variants including all four ArtifactVerifierCrossSlotRelation values on DAG provenance reasons.
/// Act: construct each refusal via build_artifact_verifier_composition_refusal and call verifier(), reason(), and failed_slot().
/// Assert: verifier() and reason() match constructor inputs and both reason.failed_slot() and refusal.failed_slot() return the exact offending input slot.
#[test]
fn refusal_failed_slot_projects_exact_input_slot_across_all_slot_attributable_reasons() {
    // Arrange
    let ticket_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let cases = [
        (
            "unaccepted_bundle_form",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactVerifierCompositionRefusalReason::UnacceptedBundleForm {
                bundle_form: SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
                target_os: ArtifactTargetOs::Linux,
            },
            ArtifactVerifierInputSlot::SignedBundle,
        ),
        (
            "unaccepted_or_incompatible_provenance_form",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactVerifierCompositionRefusalReason::UnacceptedOrIncompatibleProvenanceForm {
                bundle_form: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
                provenance_form: ArtifactProvenanceFormDescriptor::TimestampedCounterSignature,
            },
            ArtifactVerifierInputSlot::ProvenanceBundle,
        ),
        (
            "unaccepted_signer_commitment_form",
            ArtifactVerifierIdentifier::Authenticode,
            ArtifactVerifierCompositionRefusalReason::UnacceptedSignerCommitmentForm {
                signer_commitment_form: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            },
            ArtifactVerifierInputSlot::SignerKeyCommitment,
        ),
        (
            "no_admitted_trusted_signer_for_commitment_form",
            ArtifactVerifierIdentifier::AppleNotarization,
            ArtifactVerifierCompositionRefusalReason::NoAdmittedTrustedSignerForCommitmentForm {
                signer_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            },
            ArtifactVerifierInputSlot::SignerKeyCommitment,
        ),
        (
            "rotation_anchor_policy_mismatch",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactVerifierCompositionRefusalReason::RotationAnchorPolicyMismatch {
                policy: RotationAnchorRequirement::RequireRotationGuardedMlDsa87,
                actual_form: None,
            },
            ArtifactVerifierInputSlot::RotationAnchor,
        ),
        (
            "unaccepted_rotation_anchor_form",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactVerifierCompositionRefusalReason::UnacceptedRotationAnchorForm {
                anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            },
            ArtifactVerifierInputSlot::RotationAnchor,
        ),
        (
            "single_use_ticket_policy_mismatch",
            ArtifactVerifierIdentifier::Authenticode,
            ArtifactVerifierCompositionRefusalReason::SingleUseTicketPolicyMismatch {
                policy: SingleUseTicketRequirement::RequirePresenceConfirmationNonce,
                actual_form: None,
            },
            ArtifactVerifierInputSlot::SingleUseTicket,
        ),
        (
            "out_of_bounds_single_use_ticket_form",
            ArtifactVerifierIdentifier::Authenticode,
            ArtifactVerifierCompositionRefusalReason::OutOfBoundsSingleUseTicketForm {
                ticket_form,
                min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
            },
            ArtifactVerifierInputSlot::SingleUseTicket,
        ),
        (
            "unaccepted_single_use_payload_kind",
            ArtifactVerifierIdentifier::AppleNotarization,
            ArtifactVerifierCompositionRefusalReason::UnacceptedSingleUsePayloadKind {
                payload_kind: SingleUsePayloadKind::Public,
            },
            ArtifactVerifierInputSlot::SingleUseTicket,
        ),
        (
            "zero_dag_provenance_bundle_provenance",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactVerifierCompositionRefusalReason::ZeroDagProvenanceDigest {
                relation: ArtifactVerifierCrossSlotRelation::ProvenanceMatchesBundleDigestAndForm,
            },
            ArtifactVerifierInputSlot::ProvenanceBundle,
        ),
        (
            "zero_dag_provenance_signer_bundle",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactVerifierCompositionRefusalReason::ZeroDagProvenanceDigest {
                relation: ArtifactVerifierCrossSlotRelation::BundleSignerMatchesHandshakeCommitment,
            },
            ArtifactVerifierInputSlot::SignerKeyCommitment,
        ),
        (
            "zero_dag_provenance_suite_provenance",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactVerifierCompositionRefusalReason::ZeroDagProvenanceDigest {
                relation:
                    ArtifactVerifierCrossSlotRelation::ProvenanceSuiteMatchesCompatibilitySuite,
            },
            ArtifactVerifierInputSlot::CompatibilitySuite,
        ),
        (
            "zero_dag_provenance_target_matrix",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactVerifierCompositionRefusalReason::ZeroDagProvenanceDigest {
                relation: ArtifactVerifierCrossSlotRelation::BundleTargetMatchesPlanMatrixAndFloor,
            },
            ArtifactVerifierInputSlot::SignedBundle,
        ),
        (
            "mismatch_dag_provenance_bundle_provenance",
            ArtifactVerifierIdentifier::Authenticode,
            ArtifactVerifierCompositionRefusalReason::DagProvenanceLineageMismatch {
                relation: ArtifactVerifierCrossSlotRelation::ProvenanceMatchesBundleDigestAndForm,
            },
            ArtifactVerifierInputSlot::ProvenanceBundle,
        ),
        (
            "mismatch_dag_provenance_signer_bundle",
            ArtifactVerifierIdentifier::Authenticode,
            ArtifactVerifierCompositionRefusalReason::DagProvenanceLineageMismatch {
                relation: ArtifactVerifierCrossSlotRelation::BundleSignerMatchesHandshakeCommitment,
            },
            ArtifactVerifierInputSlot::SignerKeyCommitment,
        ),
        (
            "mismatch_dag_provenance_suite_provenance",
            ArtifactVerifierIdentifier::Authenticode,
            ArtifactVerifierCompositionRefusalReason::DagProvenanceLineageMismatch {
                relation:
                    ArtifactVerifierCrossSlotRelation::ProvenanceSuiteMatchesCompatibilitySuite,
            },
            ArtifactVerifierInputSlot::CompatibilitySuite,
        ),
        (
            "mismatch_dag_provenance_target_matrix",
            ArtifactVerifierIdentifier::Authenticode,
            ArtifactVerifierCompositionRefusalReason::DagProvenanceLineageMismatch {
                relation: ArtifactVerifierCrossSlotRelation::BundleTargetMatchesPlanMatrixAndFloor,
            },
            ArtifactVerifierInputSlot::SignedBundle,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, verifier, reason, expected_slot)| {
            let refusal = build_artifact_verifier_composition_refusal(
                ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
                    verifier: Some(verifier),
                    reason: Some(reason),
                },
            );
            (
                case_name,
                verifier,
                reason,
                expected_slot,
                refusal,
                reason.failed_slot(),
                refusal.failed_slot(),
            )
        })
        .collect();

    // Assert
    for (case_name, verifier, reason, expected_slot, refusal, reason_slot, refusal_slot) in results
    {
        assert_eq!(refusal.verifier(), verifier, "{case_name}: verifier");
        assert_eq!(refusal.reason(), &reason, "{case_name}: reason");
        assert_eq!(
            reason_slot,
            Some(expected_slot),
            "{case_name}: reason.failed_slot"
        );
        assert_eq!(
            refusal_slot,
            Some(expected_slot),
            "{case_name}: refusal.failed_slot"
        );
    }
} // refusal_failed_slot_projects_exact_input_slot_across_all_slot_attributable_reasons

/// Covers: IC-05, BRANCH-REFUSAL-SLOT-PROJECTION-STAGE-LEVEL
/// Contract: ArtifactVerifierCompositionRefusal::new wraps stage-level refusal reasons and returns None from failed_slot().
/// Arrange: table of all seven stage-level ArtifactVerifierCompositionRefusalReason variants.
/// Act: construct each refusal and query verifier(), reason(), reason.failed_slot(), and refusal.failed_slot().
/// Assert: verifier() and reason() match constructor inputs and failed_slot() returns None for every stage-level variant.
#[test]
fn refusal_failed_slot_returns_none_across_all_stage_level_reasons() {
    // Arrange
    let cases = [
        (
            "disallowed_execution_scope",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactVerifierCompositionRefusalReason::DisallowedExecutionScope {
                execution_scope: IdempotencyScopeKind::SagaRun,
            },
        ),
        (
            "unsupported_target_os",
            ArtifactVerifierIdentifier::Authenticode,
            ArtifactVerifierCompositionRefusalReason::UnsupportedTargetOs {
                target_os: ArtifactTargetOs::Linux,
            },
        ),
        (
            "unsupported_target_architecture",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactVerifierCompositionRefusalReason::UnsupportedTargetArchitecture {
                target_arch: ArtifactTargetArchitecture::Aarch64,
            },
        ),
        (
            "unsupported_artifact_role",
            ArtifactVerifierIdentifier::AppleNotarization,
            ArtifactVerifierCompositionRefusalReason::UnsupportedArtifactRole {
                artifact_role: NativeArtifactRole::SystemInstaller,
            },
        ),
        (
            "unsupported_update_channel",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactVerifierCompositionRefusalReason::UnsupportedUpdateChannel {
                update_channel: ArtifactUpdateChannel::Rehearsal,
            },
        ),
        (
            "missing_required_cross_slot_relation",
            ArtifactVerifierIdentifier::Authenticode,
            ArtifactVerifierCompositionRefusalReason::MissingRequiredCrossSlotRelation {
                missing_relation:
                    ArtifactVerifierCrossSlotRelation::BundleTargetMatchesPlanMatrixAndFloor,
            },
        ),
        (
            "unemitted_output_attestation_form",
            ArtifactVerifierIdentifier::AppleNotarization,
            ArtifactVerifierCompositionRefusalReason::UnemittedOutputAttestationForm {
                expected_attestation_form:
                    VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover,
                artifact_role: NativeArtifactRole::AtomicUpdatePackage,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, verifier, reason)| {
            let refusal = build_artifact_verifier_composition_refusal(
                ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
                    verifier: Some(verifier),
                    reason: Some(reason),
                },
            );
            (
                case_name,
                verifier,
                reason,
                refusal,
                reason.failed_slot(),
                refusal.failed_slot(),
            )
        })
        .collect();

    // Assert
    for (case_name, verifier, reason, refusal, reason_slot, refusal_slot) in results {
        assert_eq!(refusal.verifier(), verifier, "{case_name}: verifier");
        assert_eq!(refusal.reason(), &reason, "{case_name}: reason");
        assert_eq!(reason_slot, None, "{case_name}: reason.failed_slot");
        assert_eq!(refusal_slot, None, "{case_name}: refusal.failed_slot");
    }
} // refusal_failed_slot_returns_none_across_all_stage_level_reasons

/// Covers: IC-05, BRANCH-REFUSAL-RELATION-PROJECTION-SOME
/// Contract: violated_relation() returns Some(ArtifactVerifierCrossSlotRelation) for all nine relation-attributable refusal reason variants.
/// Arrange: table of all nine relation-attributable variants including distinct carried relations.
/// Act: query violated_relation() on each reason and its wrapped refusal.
/// Assert: both return the exact expected Some(ArtifactVerifierCrossSlotRelation).
#[test]
fn refusal_violated_relation_projects_exact_relation_across_all_relation_reasons() {
    // Arrange
    let cases = [
        (
            "unsupported_target_os",
            ArtifactVerifierCompositionRefusalReason::UnsupportedTargetOs {
                target_os: ArtifactTargetOs::Linux,
            },
            ArtifactVerifierCrossSlotRelation::BundleTargetMatchesPlanMatrixAndFloor,
        ),
        (
            "unsupported_target_architecture",
            ArtifactVerifierCompositionRefusalReason::UnsupportedTargetArchitecture {
                target_arch: ArtifactTargetArchitecture::Aarch64,
            },
            ArtifactVerifierCrossSlotRelation::BundleTargetMatchesPlanMatrixAndFloor,
        ),
        (
            "unsupported_artifact_role",
            ArtifactVerifierCompositionRefusalReason::UnsupportedArtifactRole {
                artifact_role: NativeArtifactRole::AtomicUpdatePackage,
            },
            ArtifactVerifierCrossSlotRelation::BundleTargetMatchesPlanMatrixAndFloor,
        ),
        (
            "unsupported_update_channel",
            ArtifactVerifierCompositionRefusalReason::UnsupportedUpdateChannel {
                update_channel: ArtifactUpdateChannel::Candidate,
            },
            ArtifactVerifierCrossSlotRelation::BundleTargetMatchesPlanMatrixAndFloor,
        ),
        (
            "missing_required_cross_slot_relation",
            ArtifactVerifierCompositionRefusalReason::MissingRequiredCrossSlotRelation {
                missing_relation:
                    ArtifactVerifierCrossSlotRelation::ProvenanceSuiteMatchesCompatibilitySuite,
            },
            ArtifactVerifierCrossSlotRelation::ProvenanceSuiteMatchesCompatibilitySuite,
        ),
        (
            "unaccepted_or_incompatible_provenance_form",
            ArtifactVerifierCompositionRefusalReason::UnacceptedOrIncompatibleProvenanceForm {
                bundle_form: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
                provenance_form: ArtifactProvenanceFormDescriptor::StapledNotarizationReceipt,
            },
            ArtifactVerifierCrossSlotRelation::ProvenanceMatchesBundleDigestAndForm,
        ),
        (
            "no_admitted_trusted_signer_for_commitment_form",
            ArtifactVerifierCompositionRefusalReason::NoAdmittedTrustedSignerForCommitmentForm {
                signer_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            },
            ArtifactVerifierCrossSlotRelation::BundleSignerMatchesHandshakeCommitment,
        ),
        (
            "zero_dag_provenance_digest",
            ArtifactVerifierCompositionRefusalReason::ZeroDagProvenanceDigest {
                relation: ArtifactVerifierCrossSlotRelation::ProvenanceMatchesBundleDigestAndForm,
            },
            ArtifactVerifierCrossSlotRelation::ProvenanceMatchesBundleDigestAndForm,
        ),
        (
            "dag_provenance_lineage_mismatch",
            ArtifactVerifierCompositionRefusalReason::DagProvenanceLineageMismatch {
                relation: ArtifactVerifierCrossSlotRelation::BundleSignerMatchesHandshakeCommitment,
            },
            ArtifactVerifierCrossSlotRelation::BundleSignerMatchesHandshakeCommitment,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, reason, expected_relation)| {
            let refusal = build_artifact_verifier_composition_refusal(
                ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
                    reason: Some(reason),
                    ..Default::default()
                },
            );
            (
                case_name,
                expected_relation,
                reason.violated_relation(),
                refusal.violated_relation(),
            )
        })
        .collect();

    // Assert
    for (case_name, expected_relation, reason_rel, refusal_rel) in results {
        assert_eq!(
            reason_rel,
            Some(expected_relation),
            "{case_name}: reason.violated_relation"
        );
        assert_eq!(
            refusal_rel,
            Some(expected_relation),
            "{case_name}: refusal.violated_relation"
        );
    }
} // refusal_violated_relation_projects_exact_relation_across_all_relation_reasons

/// Covers: IC-05, BRANCH-REFUSAL-RELATION-PROJECTION-NONE
/// Contract: violated_relation() returns None for all nine single-slot, execution-scope, and output-emission refusal reasons.
/// Arrange: table of all nine non-relation ArtifactVerifierCompositionRefusalReason variants.
/// Act: query violated_relation() on each reason and its wrapped refusal.
/// Assert: both return None for every non-relation variant.
#[test]
fn refusal_violated_relation_returns_none_across_all_non_relation_reasons() {
    // Arrange
    let ticket_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 32,
        },
    };
    let cases = [
        (
            "disallowed_execution_scope",
            ArtifactVerifierCompositionRefusalReason::DisallowedExecutionScope {
                execution_scope: IdempotencyScopeKind::SagaCompensation,
            },
        ),
        (
            "unaccepted_bundle_form",
            ArtifactVerifierCompositionRefusalReason::UnacceptedBundleForm {
                bundle_form: SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
                target_os: ArtifactTargetOs::Linux,
            },
        ),
        (
            "unaccepted_signer_commitment_form",
            ArtifactVerifierCompositionRefusalReason::UnacceptedSignerCommitmentForm {
                signer_commitment_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            },
        ),
        (
            "rotation_anchor_policy_mismatch",
            ArtifactVerifierCompositionRefusalReason::RotationAnchorPolicyMismatch {
                policy: RotationAnchorRequirement::RequireInitialOrRotatedMlDsa87,
                actual_form: None,
            },
        ),
        (
            "unaccepted_rotation_anchor_form",
            ArtifactVerifierCompositionRefusalReason::UnacceptedRotationAnchorForm {
                anchor_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            },
        ),
        (
            "single_use_ticket_policy_mismatch",
            ArtifactVerifierCompositionRefusalReason::SingleUseTicketPolicyMismatch {
                policy: SingleUseTicketRequirement::RequireVerificationSecret,
                actual_form: None,
            },
        ),
        (
            "out_of_bounds_single_use_ticket_form",
            ArtifactVerifierCompositionRefusalReason::OutOfBoundsSingleUseTicketForm {
                ticket_form,
                min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
            },
        ),
        (
            "unaccepted_single_use_payload_kind",
            ArtifactVerifierCompositionRefusalReason::UnacceptedSingleUsePayloadKind {
                payload_kind: SingleUsePayloadKind::Secret,
            },
        ),
        (
            "unemitted_output_attestation_form",
            ArtifactVerifierCompositionRefusalReason::UnemittedOutputAttestationForm {
                expected_attestation_form:
                    VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation,
                artifact_role: NativeArtifactRole::StandaloneExecutable,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, reason)| {
            let refusal = build_artifact_verifier_composition_refusal(
                ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
                    reason: Some(reason),
                    ..Default::default()
                },
            );
            (
                case_name,
                reason.violated_relation(),
                refusal.violated_relation(),
            )
        })
        .collect();

    // Assert
    for (case_name, reason_rel, refusal_rel) in results {
        assert_eq!(reason_rel, None, "{case_name}: reason.violated_relation");
        assert_eq!(refusal_rel, None, "{case_name}: refusal.violated_relation");
    }
} // refusal_violated_relation_returns_none_across_all_non_relation_reasons
