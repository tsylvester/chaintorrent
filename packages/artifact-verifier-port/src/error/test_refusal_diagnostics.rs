//! Unit tests for secret-free refusal, admission, and construction error diagnostics and `Error::source` in [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, ObservedServiceSettlementConstructorParamsOverrides,
    ObservedSettlementFactKind, ObservedSettlementOutcomeConstructorParamsOverrides,
    build_fencing_token, build_observed_service_settlement, build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};
use protocol_products::deployment_identity::CompatibilitySuiteIdFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::declaration::{
    ArtifactProvenanceFormDescriptor, ArtifactVerifierIdentifier,
    SignedArtifactBundleFormDescriptor,
};

use super::interface::{
    ArtifactVerifierDisposition, ArtifactVerifierErrorAdmissionError, ArtifactVerifierErrorCause,
    ArtifactVerifierErrorDomain, ArtifactVerifierRefusalDetail, ArtifactVerifierRefusalDetailKind,
    ArtifactVerifierSingleUseGuardReason, ArtifactVerifierSlotForm,
    PostOrInFlightArtifactVerifierDisposition, RecoverableArtifactVerifierRefusalDetail,
};
use super::mock::{
    ArtifactVerifierErrorConstructionErrorOverrides,
    ArtifactVerifierErrorConstructorParamsOverrides, build_artifact_verifier_error,
    build_artifact_verifier_error_construction_error,
};

/// Covers: SI-04, IC-02, XA-04, XA-08, S30, BRANCH-ERROR-DIAGNOSTICS-AND-SOURCE-REFUSAL-AND-ADMISSION
/// Contract: RefusalDetail ArtifactVerifierError, ArtifactVerifierSlotForm, ArtifactVerifierRefusalDetail, RecoverableArtifactVerifierRefusalDetail, ArtifactVerifierSingleUseGuardReason, ArtifactVerifierErrorAdmissionError, and ArtifactVerifierErrorConstructionError format secret-free metadata (including FencingToken, ObservedSettlementFactKind::name, and SingleUseFormDescriptor) and return None from Error::source.
/// Arrange: all slot forms (including secret and public single-use forms), all refusal detail variants (including ReplayedFailure with FencingToken(7) and RevertedOnServiceState), guard reasons, admission errors, and construction error holding distinctive raw ticket marker bytes.
/// Act: render Display and Debug across each type and inspect Error::source() on error types.
/// Assert: rendered text contains closed identifiers, FencingToken(7), reverted_on_service_state, and form descriptors, excludes raw payload marker bytes, and Error::source() returns None.
#[test]
fn refusal_admission_and_construction_diagnostics_format_metadata_and_return_none_source() {
    // Arrange
    let public_marker = b"RAW_PUBLIC_NONCE_MARKER";
    let secret_marker = b"RAW_SECRET_TICKET_MARKER";
    let slot_forms = [
        ArtifactVerifierSlotForm::SignedBundle {
            received_form: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
        },
        ArtifactVerifierSlotForm::ProvenanceBundle {
            received_form: ArtifactProvenanceFormDescriptor::StapledNotarizationReceipt,
        },
        ArtifactVerifierSlotForm::CompatibilitySuite {
            received_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        },
        ArtifactVerifierSlotForm::SignerKeyCommitment {
            received_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        },
        ArtifactVerifierSlotForm::RotationAnchor {
            received_form: None,
        },
        ArtifactVerifierSlotForm::RotationAnchor {
            received_form: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
        },
        ArtifactVerifierSlotForm::SingleUseTicket {
            received_form: None,
        },
        ArtifactVerifierSlotForm::SingleUseTicket {
            received_form: Some(SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::VerificationSecret {
                    declared_byte_length: 32,
                },
            }),
        },
        ArtifactVerifierSlotForm::SingleUseTicket {
            received_form: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 32,
            }),
        },
    ];
    let receipt_with_verifier_detail = ArtifactVerifierRefusalDetail::ReceiptFormRefusal {
        verifier: Some(ArtifactVerifierIdentifier::Sigstore),
        slot_form: slot_forms[0],
    };
    let unit_refusal_details = [
        ArtifactVerifierRefusalDetail::LiveLeaseConflict,
        ArtifactVerifierRefusalDetail::KeyPayloadMismatch,
        ArtifactVerifierRefusalDetail::AlreadyClaimedSingleUseOutput,
    ];
    let replayed_err =
        build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
            disposition: Some(ArtifactVerifierDisposition::SettledPostEffectFailure),
            cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                ArtifactVerifierRefusalDetail::ReplayedFailure {
                    outcome: build_observed_settlement_outcome(
                        ObservedSettlementOutcomeConstructorParamsOverrides {
                            fencing_token: Some(build_fencing_token(
                                FencingTokenConstructorParamsOverrides { sequence: Some(7) },
                            )),
                            observation: Some(build_observed_service_settlement(
                                ObservedServiceSettlementConstructorParamsOverrides {
                                    fact_kind: Some(
                                        ObservedSettlementFactKind::RevertedOnServiceState,
                                    ),
                                    ..Default::default()
                                },
                            )),
                            ..Default::default()
                        },
                    ),
                },
            )),
            unconsumed_single_use_ticket: Some(None),
        });
    let receipt_err =
        build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
            disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
            cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                ArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                    verifier: None,
                    slot_form: slot_forms[7],
                },
            )),
            unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                        declared_byte_length: public_marker.len(),
                    }),
                    material: Some(SingleUseMaterial::Public(public_marker.to_vec())),
                },
            ))),
        });
    let recoverable_detail = RecoverableArtifactVerifierRefusalDetail::UnselectedIdentifier {
        identifier: ArtifactVerifierIdentifier::AppleNotarization,
    };
    let guard_post = ArtifactVerifierSingleUseGuardReason::PostOrInFlightDisposition {
        disposition: PostOrInFlightArtifactVerifierDisposition::AmbiguousInFlight,
    };
    let guard_detail = ArtifactVerifierSingleUseGuardReason::NonRecoverableRefusalDetail {
        detail_kind: ArtifactVerifierRefusalDetailKind::AlreadyClaimedOutput,
    };
    let admission_name = ArtifactVerifierErrorAdmissionError::UnrecognizedIdentifierName {
        domain: ArtifactVerifierErrorDomain::RecoveryAction,
        unrecognized_name: "skip_signature_check".to_owned(),
    };
    let admission_wire = ArtifactVerifierErrorAdmissionError::InvalidWireCode {
        domain: ArtifactVerifierErrorDomain::Disposition,
        wire_code: 0_u8,
    };
    let construction_err = build_artifact_verifier_error_construction_error(
        ArtifactVerifierErrorConstructionErrorOverrides {
            reason: Some(guard_detail),
            unconsumed_single_use_ticket: Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                        secret_form: SecretFormDescriptor::VerificationSecret {
                            declared_byte_length: secret_marker.len(),
                        },
                    }),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                                declared_byte_length: secret_marker.len(),
                            }),
                            secret_bytes: Some(secret_marker.to_vec()),
                        },
                    ))),
                },
            )),
        },
    );

    // Act
    let slot_displays: Vec<String> = slot_forms.iter().map(ToString::to_string).collect();
    let receipt_with_verifier_display = format!("{receipt_with_verifier_detail}");
    let unit_refusal_displays: Vec<String> = unit_refusal_details
        .iter()
        .map(ToString::to_string)
        .collect();
    let replayed_display = format!("{replayed_err}");
    let replayed_debug = format!("{replayed_err:?}");
    let receipt_display = format!("{receipt_err}");
    let receipt_debug = format!("{receipt_err:?}");
    let recoverable_display = format!("{recoverable_detail}");
    let guard_post_display = format!("{guard_post}");
    let guard_detail_display = format!("{guard_detail}");
    let admission_name_display = format!("{admission_name}");
    let admission_wire_display = format!("{admission_wire}");
    let construction_display = format!("{construction_err}");
    let construction_debug = format!("{construction_err:?}");

    // Assert
    assert!(slot_displays[0].contains("signed_bundle_sigstore_cosign"));
    assert!(slot_displays[1].contains("provenance_stapled_notarization_receipt"));
    assert!(slot_displays[2].contains("compatibility_suite_id_bytes64"));
    assert!(slot_displays[3].contains("handshake_key_commitment_pq_or_hybrid"));
    assert!(slot_displays[4].contains("none"));
    assert!(slot_displays[5].contains("pq_key_commitment_rotation_guarded_ml_dsa_87"));
    assert!(slot_displays[6].contains("none"));
    assert!(slot_displays[7].contains("verification_secret:memory_only:32B"));
    assert!(slot_displays[8].contains("presence_confirmation_nonce:32B"));
    assert!(receipt_with_verifier_display.contains("verifier=sigstore"));
    assert_eq!(unit_refusal_displays[0], "live_lease_conflict");
    assert_eq!(unit_refusal_displays[1], "key_payload_mismatch");
    assert_eq!(unit_refusal_displays[2], "already_claimed_output");
    assert!(replayed_display.contains("FencingToken(7)"));
    assert!(replayed_display.contains("reverted_on_service_state"));
    assert!(replayed_display.contains("inspect_recorded_settlement"));
    assert!(replayed_debug.contains("reverted_on_service_state"));
    assert!(replayed_err.source().is_none());
    assert!(receipt_display.contains("artifact-verifier-port"));
    assert!(receipt_display.contains("presence_confirmation_nonce:23B"));
    assert!(!receipt_display.contains("RAW_PUBLIC_NONCE_MARKER"));
    assert!(!receipt_debug.contains("RAW_PUBLIC_NONCE_MARKER"));
    assert!(receipt_err.source().is_none());
    assert!(recoverable_display.contains("apple_notarization"));
    assert!(guard_post_display.contains("ambiguous_in_flight"));
    assert!(guard_detail_display.contains("already_claimed_output"));
    assert!(admission_name_display.contains("recovery_action"));
    assert!(admission_wire_display.contains("disposition"));
    assert!(admission_name.source().is_none());
    assert!(admission_wire.source().is_none());
    assert!(construction_display.contains("already_claimed_output"));
    assert!(construction_display.contains("verification_secret:memory_only:24B"));
    assert!(!construction_display.contains("RAW_SECRET_TICKET_MARKER"));
    assert!(!construction_debug.contains("RAW_SECRET_TICKET_MARKER"));
    assert!(construction_err.source().is_none());
} // refusal_admission_and_construction_diagnostics_format_metadata_and_return_none_source
