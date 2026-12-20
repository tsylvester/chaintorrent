//! Unit tests for canonical `Ord`/`BTreeSet` ordering and standalone function-mock conformance in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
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
    ArtifactVerifierInputFormsOverrides, ArtifactVerifierOutputForms, NativeArtifactRole,
    RotationAnchorRequirement, SignedArtifactBundleFormDescriptor, SingleUseTicketRequirement,
    VerifiedArtifactAttestationFormDescriptor, VerifiedAttestationSlotInheritance,
    build_artifact_verifier_input_forms,
};

use super::{
    AdmitArtifactVerifierCompositionFn, ArtifactCrossSlotLineageOverrides,
    ArtifactVerifierAcceptanceDepsOverrides, ArtifactVerifierAcceptanceParamsOverrides,
    ArtifactVerifierAcceptancePayloadOverrides,
    ArtifactVerifierCompositionRefusalConstructorParamsOverrides,
    ArtifactVerifierCompositionRefusalReason, ArtifactVerifierDagProvenanceOverrides,
    build_artifact_cross_slot_lineage, build_artifact_verifier_acceptance_deps,
    build_artifact_verifier_acceptance_params, build_artifact_verifier_acceptance_payload,
    build_artifact_verifier_composition_refusal,
    build_artifact_verifier_composition_refusal_constructor_params,
    build_artifact_verifier_dag_provenance, mock_admit_artifact_verifier_composition,
};

/// Covers: IC-05, BRANCH-CLOSED-SET-AND-VALUE-ORDER
/// Contract: derived Ord orders all eighteen ArtifactVerifierCompositionRefusalReason variants and owned composite structs strictly by declared variant and field order inside BTreeSet.
/// Arrange: all eighteen refusal reason variants in declared order plus a second UnacceptedBundleForm differing in target_os, and distinct built instances of all ordered structs owned by acceptance.
/// Act: insert each sequence into a BTreeSet and compare adjacent elements via Ord::cmp.
/// Assert: BTreeSet iteration matches the exact declared variant and field ordering across every ordered type.
#[test]
fn closed_set_and_value_order_matches_declared_variant_and_field_order() {
    // Arrange
    let nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let expected_reasons = vec![
        ArtifactVerifierCompositionRefusalReason::DisallowedExecutionScope {
            execution_scope: IdempotencyScopeKind::SagaRun,
        },
        ArtifactVerifierCompositionRefusalReason::UnsupportedTargetOs {
            target_os: ArtifactTargetOs::Linux,
        },
        ArtifactVerifierCompositionRefusalReason::UnsupportedTargetArchitecture {
            target_arch: ArtifactTargetArchitecture::X86_64,
        },
        ArtifactVerifierCompositionRefusalReason::UnsupportedArtifactRole {
            artifact_role: NativeArtifactRole::StandaloneExecutable,
        },
        ArtifactVerifierCompositionRefusalReason::UnsupportedUpdateChannel {
            update_channel: ArtifactUpdateChannel::Stable,
        },
        ArtifactVerifierCompositionRefusalReason::MissingRequiredCrossSlotRelation {
            missing_relation:
                ArtifactVerifierCrossSlotRelation::ProvenanceMatchesBundleDigestAndForm,
        },
        ArtifactVerifierCompositionRefusalReason::UnacceptedBundleForm {
            bundle_form: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
            target_os: ArtifactTargetOs::Linux,
        },
        ArtifactVerifierCompositionRefusalReason::UnacceptedBundleForm {
            bundle_form: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
            target_os: ArtifactTargetOs::Windows,
        },
        ArtifactVerifierCompositionRefusalReason::UnacceptedOrIncompatibleProvenanceForm {
            bundle_form: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
            provenance_form: ArtifactProvenanceFormDescriptor::TimestampedCounterSignature,
        },
        ArtifactVerifierCompositionRefusalReason::UnacceptedSignerCommitmentForm {
            signer_commitment_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
        },
        ArtifactVerifierCompositionRefusalReason::NoAdmittedTrustedSignerForCommitmentForm {
            signer_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        },
        ArtifactVerifierCompositionRefusalReason::RotationAnchorPolicyMismatch {
            policy: RotationAnchorRequirement::RequireRotationGuardedMlDsa87,
            actual_form: None,
        },
        ArtifactVerifierCompositionRefusalReason::UnacceptedRotationAnchorForm {
            anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        },
        ArtifactVerifierCompositionRefusalReason::SingleUseTicketPolicyMismatch {
            policy: SingleUseTicketRequirement::RequirePresenceConfirmationNonce,
            actual_form: None,
        },
        ArtifactVerifierCompositionRefusalReason::OutOfBoundsSingleUseTicketForm {
            ticket_form: nonce_form,
            min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
            max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
        },
        ArtifactVerifierCompositionRefusalReason::UnacceptedSingleUsePayloadKind {
            payload_kind: SingleUsePayloadKind::Public,
        },
        ArtifactVerifierCompositionRefusalReason::ZeroDagProvenanceDigest {
            relation: ArtifactVerifierCrossSlotRelation::ProvenanceMatchesBundleDigestAndForm,
        },
        ArtifactVerifierCompositionRefusalReason::DagProvenanceLineageMismatch {
            relation: ArtifactVerifierCrossSlotRelation::BundleSignerMatchesHandshakeCommitment,
        },
        ArtifactVerifierCompositionRefusalReason::UnemittedOutputAttestationForm {
            expected_attestation_form:
                VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation,
            artifact_role: NativeArtifactRole::StandaloneExecutable,
        },
    ];
    let deps_set = BTreeSet::from([build_artifact_verifier_acceptance_deps(
        ArtifactVerifierAcceptanceDepsOverrides::default(),
    )]);
    let lineage_low = build_artifact_cross_slot_lineage(ArtifactCrossSlotLineageOverrides {
        primary_slot_producer_digest: Some([0x10_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        peer_expected_producer_digest: Some([0x10_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
    });
    let lineage_high = build_artifact_cross_slot_lineage(ArtifactCrossSlotLineageOverrides {
        primary_slot_producer_digest: Some([0x20_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        peer_expected_producer_digest: Some([0x20_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
    });
    let prov_low = build_artifact_verifier_dag_provenance(ArtifactVerifierDagProvenanceOverrides {
        bundle_and_provenance_lineage: Some(None),
        ..Default::default()
    });
    let prov_high =
        build_artifact_verifier_dag_provenance(ArtifactVerifierDagProvenanceOverrides {
            bundle_and_provenance_lineage: Some(Some(lineage_high)),
            ..Default::default()
        });
    let payload_low =
        build_artifact_verifier_acceptance_payload(ArtifactVerifierAcceptancePayloadOverrides {
            input_forms: Some(build_artifact_verifier_input_forms(
                ArtifactVerifierInputFormsOverrides {
                    bundle_form: Some(SignedArtifactBundleFormDescriptor::SigstoreCosignBundle),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let payload_high =
        build_artifact_verifier_acceptance_payload(ArtifactVerifierAcceptancePayloadOverrides {
            input_forms: Some(build_artifact_verifier_input_forms(
                ArtifactVerifierInputFormsOverrides {
                    bundle_form: Some(SignedArtifactBundleFormDescriptor::AppleNotarizedTicket),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let params_low = build_artifact_verifier_composition_refusal_constructor_params(
        ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
            verifier: Some(ArtifactVerifierIdentifier::Sigstore),
            ..Default::default()
        },
    );
    let params_high = build_artifact_verifier_composition_refusal_constructor_params(
        ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
            verifier: Some(ArtifactVerifierIdentifier::AppleNotarization),
            ..Default::default()
        },
    );
    let refusal_low = build_artifact_verifier_composition_refusal(
        ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
            verifier: Some(ArtifactVerifierIdentifier::Sigstore),
            ..Default::default()
        },
    );
    let refusal_high = build_artifact_verifier_composition_refusal(
        ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
            verifier: Some(ArtifactVerifierIdentifier::AppleNotarization),
            ..Default::default()
        },
    );

    // Act
    let ordered_reasons: Vec<_> = expected_reasons
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_lineages: Vec<_> = BTreeSet::from([lineage_high, lineage_low])
        .into_iter()
        .collect();
    let ordered_provenances: Vec<_> = BTreeSet::from([prov_high, prov_low]).into_iter().collect();
    let ordered_payloads: Vec<_> = BTreeSet::from([payload_high, payload_low])
        .into_iter()
        .collect();
    let ordered_params: Vec<_> = BTreeSet::from([params_high, params_low])
        .into_iter()
        .collect();
    let ordered_refusals: Vec<_> = BTreeSet::from([refusal_high, refusal_low])
        .into_iter()
        .collect();

    // Assert
    assert_eq!(ordered_reasons, expected_reasons);
    for pair in ordered_reasons.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(deps_set.len(), 1);
    assert_eq!(ordered_lineages, vec![lineage_low, lineage_high]);
    assert_eq!(ordered_provenances, vec![prov_low, prov_high]);
    assert_eq!(ordered_payloads, vec![payload_low, payload_high]);
    assert_eq!(ordered_params, vec![params_low, params_high]);
    assert_eq!(ordered_refusals, vec![refusal_low, refusal_high]);
} // closed_set_and_value_order_matches_declared_variant_and_field_order

/// Covers: IC-05, BRANCH-COMPOSITION-ADMITTED
/// Contract: mock_admit_artifact_verifier_composition conforms to AdmitArtifactVerifierCompositionFn and returns canonical FreshInstallActivation output forms.
/// Arrange: built default deps, params, and payload bound to AdmitArtifactVerifierCompositionFn.
/// Act: invoke mock_admit_artifact_verifier_composition through the AdmitArtifactVerifierCompositionFn function pointer.
/// Assert: returns Ok with FreshInstallActivation and VerifiedAttestationSlotInheritance::canonical().
#[test]
fn mock_admit_artifact_verifier_composition_conforms_to_fn_pointer_signature() {
    // Arrange
    let accept_fn: AdmitArtifactVerifierCompositionFn = mock_admit_artifact_verifier_composition;
    let deps =
        build_artifact_verifier_acceptance_deps(ArtifactVerifierAcceptanceDepsOverrides::default());
    let params = build_artifact_verifier_acceptance_params(
        ArtifactVerifierAcceptanceParamsOverrides::default(),
    );
    let payload = build_artifact_verifier_acceptance_payload(
        ArtifactVerifierAcceptancePayloadOverrides::default(),
    );

    // Act
    let outcome = accept_fn(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Ok(ArtifactVerifierOutputForms {
            attestation_form: VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation,
            inheritance: VerifiedAttestationSlotInheritance::canonical(),
        })
    );
} // mock_admit_artifact_verifier_composition_conforms_to_fn_pointer_signature
