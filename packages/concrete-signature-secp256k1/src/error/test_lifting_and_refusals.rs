//! Unit tests for pre-decode `SignatureCompositionRefusal` slot mapping and receipt-refusal lifting (`CR-03`, `X33`).

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseScope};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};
use signature_port::acceptance::{
    SignatureCompositionRefusal, SignatureProtocolFormBinding, SignatureSigningCustodyForm,
};
use signature_port::declaration::{
    DigitalSignatureFormDescriptor, SignatureCollaboratorSet, SignatureContextPolicy,
    SignatureIdentifier, SignatureInputSlot, SignatureKeyUsageIsolation, SignatureLayerRole,
    SignatureMessageFormDescriptor, SignatureOperationKind, SignatureSignInputSlot,
    SignatureVerifyInputSlot, SigningKeyConstructorParamsOverrides, SigningKeyFormDescriptor,
    VerifyingKeyFormDescriptor, build_single_use_signing_material,
};
use signature_port::error::{
    SignatureDisposition, SignatureError, SignatureErrorClassification,
    SignatureErrorParamsOverrides, SignaturePreEffectDisposition, SignatureRecoverableSignCause,
    SignatureRefusalDetail, SignatureVerifyCause, build_signature_error_params,
};

use crate::declaration::SECP256K1_MEMBER_IDENTIFIER;
use crate::error::{
    Secp256k1Error, Secp256k1ReceiptRefusalOperation, Secp256k1ReceiptRefusalParamsOverrides,
    build_secp256k1_receipt_refusal_params,
};

fn all_24_composition_refusals() -> Vec<SignatureCompositionRefusal> {
    vec![
        SignatureCompositionRefusal::CollaboratorSetMismatch {
            member_identifier: SECP256K1_MEMBER_IDENTIFIER,
            scheme_id: SignatureSchemeId::Secp256k1,
            expected_set: SignatureCollaboratorSet::None,
            actual_set: SignatureCollaboratorSet::RandomSource,
        },
        SignatureCompositionRefusal::OperationMismatch {
            planned_operation: SignatureOperationKind::Sign,
            actual_operation: SignatureOperationKind::Verify,
        },
        SignatureCompositionRefusal::PqRotationAndMigrationAuthorityDenied {
            member_identifier: SECP256K1_MEMBER_IDENTIFIER,
            scheme_id: SignatureSchemeId::Secp256k1,
            layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
        },
        SignatureCompositionRefusal::SchemeDisallowedForLayer {
            member_identifier: SECP256K1_MEMBER_IDENTIFIER,
            scheme_id: SignatureSchemeId::Secp256k1,
            layer_role: SignatureLayerRole::HandshakeAndContent,
        },
        SignatureCompositionRefusal::ContextPolicyDisallowedForLayerAndScheme {
            scheme_id: SignatureSchemeId::Secp256k1,
            layer_role: SignatureLayerRole::ClaimVoucherAttestation,
            context_policy: SignatureContextPolicy::EmptyExternalStandard,
        },
        SignatureCompositionRefusal::SigningKeySchemeOrIsolationMismatch {
            expected_scheme: SignatureSchemeId::Secp256k1,
            actual_scheme: SignatureSchemeId::Ed25519,
            expected_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
            actual_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
        },
        SignatureCompositionRefusal::SigningKeyMaterialKindMismatch {
            layer_role: SignatureLayerRole::BaseChainAccountAndIntent,
            expected_kind: SecretMaterialKind::IdentitySigningKey,
            actual_kind: SecretMaterialKind::PostQuantumAnchorKey,
        },
        SignatureCompositionRefusal::UnacceptedSigningKeyForm {
            member_identifier: SECP256K1_MEMBER_IDENTIFIER,
            form_descriptor: SigningKeyFormDescriptor::Ed25519IdentitySeed,
        },
        SignatureCompositionRefusal::MemoryOnlySigningCustodyForbidden {
            custody_class: SecretCustodyClass::MemoryOnly,
        },
        SignatureCompositionRefusal::InvalidSingleUseSigningScope {
            actual_scope: SingleUseScope::AssetScope,
        },
        SignatureCompositionRefusal::InvalidSingleUseSigningPayloadKind {
            actual_kind: SingleUsePayloadKind::Public,
        },
        SignatureCompositionRefusal::SigningCustodyDescriptorMismatch {
            signing_key_form: SigningKeyFormDescriptor::Secp256k1IdentityScalar,
            actual_custody_form: SignatureSigningCustodyForm::for_persistent_key(
                SigningKeyFormDescriptor::Ed25519IdentitySeed,
            ),
        },
        SignatureCompositionRefusal::UnacceptedVerifyingKeyForm {
            member_identifier: SECP256K1_MEMBER_IDENTIFIER,
            expected_scheme: SignatureSchemeId::Secp256k1,
            form_descriptor: VerifyingKeyFormDescriptor::Ed25519,
        },
        SignatureCompositionRefusal::UnacceptedDigitalSignatureForm {
            member_identifier: SECP256K1_MEMBER_IDENTIFIER,
            expected_scheme: SignatureSchemeId::Secp256k1,
            expected_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
            form_descriptor: DigitalSignatureFormDescriptor::Ed25519,
        },
        SignatureCompositionRefusal::MessageLayerOrContextMismatch {
            planned_layer_role: SignatureLayerRole::BaseChainAccountAndIntent,
            message_layer_role: SignatureLayerRole::ClaimVoucherAttestation,
            planned_context_policy: SignatureContextPolicy::RequiredNonEmpty,
            message_context_policy: SignatureContextPolicy::RequiredNonEmpty,
            planned_replay_mode: Some(ReplayKeyingModeIdentifier::IntentCounter),
            message_replay_mode: Some(ReplayKeyingModeIdentifier::VoucherIdentifier),
        },
        SignatureCompositionRefusal::UnacceptedMessageForm {
            member_identifier: SECP256K1_MEMBER_IDENTIFIER,
            form_descriptor: SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext,
        },
        SignatureCompositionRefusal::IncompatibleProtocolFormBinding {
            layer_role: SignatureLayerRole::BaseChainAccountAndIntent,
            scheme_id: SignatureSchemeId::Secp256k1,
            binding: SignatureProtocolFormBinding::PrincipalWidth(
                PrincipalIdFormDescriptor::ProtocolBytes64,
            ),
        },
        SignatureCompositionRefusal::ZeroProvenanceCommitment,
        SignatureCompositionRefusal::TooManyProvenanceCommitments {
            actual_count: 65,
            max_count: 64,
        },
        SignatureCompositionRefusal::ProvenanceSignerCommitmentMismatch {
            operation: SignatureOperationKind::Verify,
        },
        SignatureCompositionRefusal::MissingCompositeComponentProvenance {
            scheme_id: SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
        },
        SignatureCompositionRefusal::UnexpectedCompositeComponentProvenance {
            scheme_id: SignatureSchemeId::Secp256k1,
        },
        SignatureCompositionRefusal::DuplicateCompositeComponentProvenance {
            scheme_id: SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
        },
        SignatureCompositionRefusal::CompositeComponentKeyReuseForbidden {
            scheme_id: SignatureSchemeId::Secp256k1,
            isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
        },
    ]
}

/// Covers: CR-03, X33, BRANCH-MAP-SIGN-RECEIPT-REFUSAL-SLOT
/// Contract: map_sign_receipt_refusal_slot maps all twenty-four closed SignatureCompositionRefusal variants exhaustively to MessageTranscript (six variants) or SigningKey (eighteen variants).
/// Arrange: all twenty-four closed SignatureCompositionRefusal variants paired with their declared expected SignatureSignInputSlot.
/// Act: evaluate Secp256k1Error::map_sign_receipt_refusal_slot across every variant.
/// Assert: all twenty-four mapped slots match their exact expected SignatureSignInputSlot (6 MessageTranscript and 18 SigningKey).
#[test]
fn map_sign_receipt_refusal_slot_maps_all_24_composition_refusals_exhaustively() {
    // Arrange
    let refusals = all_24_composition_refusals();
    let expected_slots = [
        SignatureSignInputSlot::SigningKey,
        SignatureSignInputSlot::SigningKey,
        SignatureSignInputSlot::MessageTranscript,
        SignatureSignInputSlot::MessageTranscript,
        SignatureSignInputSlot::MessageTranscript,
        SignatureSignInputSlot::SigningKey,
        SignatureSignInputSlot::SigningKey,
        SignatureSignInputSlot::SigningKey,
        SignatureSignInputSlot::SigningKey,
        SignatureSignInputSlot::SigningKey,
        SignatureSignInputSlot::SigningKey,
        SignatureSignInputSlot::SigningKey,
        SignatureSignInputSlot::SigningKey,
        SignatureSignInputSlot::SigningKey,
        SignatureSignInputSlot::MessageTranscript,
        SignatureSignInputSlot::MessageTranscript,
        SignatureSignInputSlot::MessageTranscript,
        SignatureSignInputSlot::SigningKey,
        SignatureSignInputSlot::SigningKey,
        SignatureSignInputSlot::SigningKey,
        SignatureSignInputSlot::SigningKey,
        SignatureSignInputSlot::SigningKey,
        SignatureSignInputSlot::SigningKey,
        SignatureSignInputSlot::SigningKey,
    ];

    // Act
    let actual_slots: Vec<SignatureSignInputSlot> = refusals
        .iter()
        .map(Secp256k1Error::map_sign_receipt_refusal_slot)
        .collect();
    let message_count = actual_slots
        .iter()
        .filter(|slot| **slot == SignatureSignInputSlot::MessageTranscript)
        .count();
    let signing_key_count = actual_slots
        .iter()
        .filter(|slot| **slot == SignatureSignInputSlot::SigningKey)
        .count();

    // Assert
    assert_eq!(actual_slots.len(), 24);
    assert_eq!(actual_slots, expected_slots);
    assert_eq!(message_count, 6);
    assert_eq!(signing_key_count, 18);
} // map_sign_receipt_refusal_slot_maps_all_24_composition_refusals_exhaustively

/// Covers: CR-03, X33, BRANCH-MAP-VERIFY-RECEIPT-REFUSAL-SLOT
/// Contract: map_verify_receipt_refusal_slot maps all twenty-four closed SignatureCompositionRefusal variants exhaustively to DigitalSignature (two variants), MessageTranscript (six variants), or VerifyingKey (sixteen variants).
/// Arrange: all twenty-four closed SignatureCompositionRefusal variants paired with their declared expected SignatureVerifyInputSlot.
/// Act: evaluate Secp256k1Error::map_verify_receipt_refusal_slot across every variant.
/// Assert: all twenty-four mapped slots match their exact expected SignatureVerifyInputSlot (2 DigitalSignature, 6 MessageTranscript, and 16 VerifyingKey).
#[test]
fn map_verify_receipt_refusal_slot_maps_all_24_composition_refusals_exhaustively() {
    // Arrange
    let refusals = all_24_composition_refusals();
    let expected_slots = [
        SignatureVerifyInputSlot::VerifyingKey,
        SignatureVerifyInputSlot::VerifyingKey,
        SignatureVerifyInputSlot::MessageTranscript,
        SignatureVerifyInputSlot::MessageTranscript,
        SignatureVerifyInputSlot::MessageTranscript,
        SignatureVerifyInputSlot::VerifyingKey,
        SignatureVerifyInputSlot::VerifyingKey,
        SignatureVerifyInputSlot::VerifyingKey,
        SignatureVerifyInputSlot::VerifyingKey,
        SignatureVerifyInputSlot::VerifyingKey,
        SignatureVerifyInputSlot::VerifyingKey,
        SignatureVerifyInputSlot::VerifyingKey,
        SignatureVerifyInputSlot::VerifyingKey,
        SignatureVerifyInputSlot::DigitalSignature,
        SignatureVerifyInputSlot::MessageTranscript,
        SignatureVerifyInputSlot::MessageTranscript,
        SignatureVerifyInputSlot::MessageTranscript,
        SignatureVerifyInputSlot::VerifyingKey,
        SignatureVerifyInputSlot::VerifyingKey,
        SignatureVerifyInputSlot::DigitalSignature,
        SignatureVerifyInputSlot::VerifyingKey,
        SignatureVerifyInputSlot::VerifyingKey,
        SignatureVerifyInputSlot::VerifyingKey,
        SignatureVerifyInputSlot::VerifyingKey,
    ];

    // Act
    let actual_slots: Vec<SignatureVerifyInputSlot> = refusals
        .iter()
        .map(Secp256k1Error::map_verify_receipt_refusal_slot)
        .collect();
    let signature_count = actual_slots
        .iter()
        .filter(|slot| **slot == SignatureVerifyInputSlot::DigitalSignature)
        .count();
    let message_count = actual_slots
        .iter()
        .filter(|slot| **slot == SignatureVerifyInputSlot::MessageTranscript)
        .count();
    let verifying_key_count = actual_slots
        .iter()
        .filter(|slot| **slot == SignatureVerifyInputSlot::VerifyingKey)
        .count();

    // Assert
    assert_eq!(actual_slots.len(), 24);
    assert_eq!(actual_slots, expected_slots);
    assert_eq!(signature_count, 2);
    assert_eq!(message_count, 6);
    assert_eq!(verifying_key_count, 16);
} // map_verify_receipt_refusal_slot_maps_all_24_composition_refusals_exhaustively

/// Covers: CR-03, X33, BRANCH-RECEIPT-REFUSAL-SIGN-TO-SIGNATURE-ERROR
/// Contract: receipt_refusal_signature_error lifts a Sign pre-decode SignatureCompositionRefusal into SignatureError ValueRefusal ReceiptFormRefusal with member_source == None while preserving unconsumed SingleUseSigningMaterial by move.
/// Arrange: default Secp256k1ReceiptRefusalParams from build_secp256k1_receipt_refusal_params and an overridden MessageTranscript refusal carrying SingleUseSigningMaterial, paired with independent expected SignatureError values.
/// Act: invoke Secp256k1Error::receipt_refusal_signature_error on both inputs.
/// Assert: both lifted errors equal expected SignatureError values, expose member_source == None and expected ReceiptFormRefusal slots, and move SingleUseSigningMaterial out intact when supplied.
#[test]
fn receipt_refusal_signature_error_lifts_sign_refusal_and_preserves_single_use_material() {
    // Arrange
    let expected_material =
        build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
            form_descriptor: Some(SigningKeyFormDescriptor::Secp256k1IdentityScalar),
            ..SigningKeyConstructorParamsOverrides::default()
        });
    let default_params =
        build_secp256k1_receipt_refusal_params(Secp256k1ReceiptRefusalParamsOverrides::default());
    let default_stage_key = default_params.stage_idempotency_key;
    let expected_default = SignatureError::new(build_signature_error_params(
        SignatureErrorParamsOverrides {
            member_identifier: Some(SignatureIdentifier::Secp256k1),
            stage_idempotency_key: Some(default_stage_key),
            classification: Some(SignatureErrorClassification::SignPreEffect {
                disposition: SignaturePreEffectDisposition::ValueRefusal,
                cause: SignatureRecoverableSignCause::ReceiptFormRefusal {
                    expected_slot: SignatureSignInputSlot::SigningKey,
                },
                unconsumed_signing_material: None,
            }),
        },
    ));

    let msg_refusal_params =
        build_secp256k1_receipt_refusal_params(Secp256k1ReceiptRefusalParamsOverrides {
            refusal: Some(
                SignatureCompositionRefusal::PqRotationAndMigrationAuthorityDenied {
                    member_identifier: SECP256K1_MEMBER_IDENTIFIER,
                    scheme_id: SignatureSchemeId::Secp256k1,
                    layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
                },
            ),
            stage_idempotency_key: Some(None),
            operation: Some(Secp256k1ReceiptRefusalOperation::Sign {
                unconsumed_signing_material: Some(build_single_use_signing_material(
                    SigningKeyConstructorParamsOverrides {
                        form_descriptor: Some(SigningKeyFormDescriptor::Secp256k1IdentityScalar),
                        ..SigningKeyConstructorParamsOverrides::default()
                    },
                )),
            }),
        });
    let expected_msg_refusal = SignatureError::new(build_signature_error_params(
        SignatureErrorParamsOverrides {
            member_identifier: Some(SignatureIdentifier::Secp256k1),
            stage_idempotency_key: Some(None),
            classification: Some(SignatureErrorClassification::SignPreEffect {
                disposition: SignaturePreEffectDisposition::ValueRefusal,
                cause: SignatureRecoverableSignCause::ReceiptFormRefusal {
                    expected_slot: SignatureSignInputSlot::MessageTranscript,
                },
                unconsumed_signing_material: Some(build_single_use_signing_material(
                    SigningKeyConstructorParamsOverrides {
                        form_descriptor: Some(SigningKeyFormDescriptor::Secp256k1IdentityScalar),
                        ..SigningKeyConstructorParamsOverrides::default()
                    },
                )),
            }),
        },
    ));

    // Act
    let lifted_default = Secp256k1Error::receipt_refusal_signature_error(default_params);
    let lifted_msg = Secp256k1Error::receipt_refusal_signature_error(msg_refusal_params);

    // Assert
    assert_eq!(lifted_default, expected_default);
    assert!(lifted_default.member_source().is_none());
    assert_eq!(
        lifted_default.refusal_detail(),
        Some(&SignatureRefusalDetail::ReceiptFormRefusal {
            expected_slot: SignatureInputSlot::SigningKey,
        }),
    );

    assert_eq!(lifted_msg, expected_msg_refusal);
    assert!(lifted_msg.member_source().is_none());
    assert_eq!(
        lifted_msg.refusal_detail(),
        Some(&SignatureRefusalDetail::ReceiptFormRefusal {
            expected_slot: SignatureInputSlot::MessageTranscript,
        }),
    );
    assert_eq!(
        lifted_msg.into_unconsumed_signing_material().as_ref(),
        Some(&expected_material),
    );
} // receipt_refusal_signature_error_lifts_sign_refusal_and_preserves_single_use_material

/// Covers: CR-03, X33, BRANCH-RECEIPT-REFUSAL-VERIFY-TO-SIGNATURE-ERROR
/// Contract: receipt_refusal_signature_error lifts a Verify pre-decode SignatureCompositionRefusal into SignatureError ValueRefusal ReceiptFormRefusal with member_source == None and has_unconsumed_signing_material == false.
/// Arrange: Verify receipt-refusal parameters targeting VerifyingKey, MessageTranscript, and DigitalSignature slots alongside independent expected SignatureError values.
/// Act: invoke Secp256k1Error::receipt_refusal_signature_error for each Verify slot.
/// Assert: each lifted error equals its expected SignatureError, reports ValueRefusal, Verify, expected ReceiptFormRefusal slot, member_source == None, and has_unconsumed_signing_material == false.
#[test]
fn receipt_refusal_signature_error_lifts_verify_refusal_for_all_three_slots() {
    // Arrange
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let cases = [
        (
            SignatureCompositionRefusal::UnacceptedVerifyingKeyForm {
                member_identifier: SECP256K1_MEMBER_IDENTIFIER,
                expected_scheme: SignatureSchemeId::Secp256k1,
                form_descriptor: VerifyingKeyFormDescriptor::Ed25519,
            },
            SignatureVerifyInputSlot::VerifyingKey,
            SignatureInputSlot::VerifyingKey,
        ),
        (
            SignatureCompositionRefusal::UnacceptedMessageForm {
                member_identifier: SECP256K1_MEMBER_IDENTIFIER,
                form_descriptor: SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext,
            },
            SignatureVerifyInputSlot::MessageTranscript,
            SignatureInputSlot::MessageTranscript,
        ),
        (
            SignatureCompositionRefusal::UnacceptedDigitalSignatureForm {
                member_identifier: SECP256K1_MEMBER_IDENTIFIER,
                expected_scheme: SignatureSchemeId::Secp256k1,
                expected_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
                form_descriptor: DigitalSignatureFormDescriptor::Ed25519,
            },
            SignatureVerifyInputSlot::DigitalSignature,
            SignatureInputSlot::DigitalSignature,
        ),
    ];

    // Act
    let results: Vec<(SignatureError, SignatureError, SignatureInputSlot)> = cases
        .into_iter()
        .map(|(refusal, expected_verify_slot, expected_input_slot)| {
            let expected = SignatureError::new(build_signature_error_params(
                SignatureErrorParamsOverrides {
                    member_identifier: Some(SignatureIdentifier::Secp256k1),
                    stage_idempotency_key: Some(Some(stage_key)),
                    classification: Some(SignatureErrorClassification::Verify {
                        disposition: SignatureDisposition::ValueRefusal,
                        cause: SignatureVerifyCause::ReceiptFormRefusal {
                            expected_slot: expected_verify_slot,
                        },
                    }),
                },
            ));
            let lifted = Secp256k1Error::receipt_refusal_signature_error(
                build_secp256k1_receipt_refusal_params(Secp256k1ReceiptRefusalParamsOverrides {
                    refusal: Some(refusal),
                    stage_idempotency_key: Some(Some(stage_key)),
                    operation: Some(Secp256k1ReceiptRefusalOperation::Verify),
                }),
            );
            (lifted, expected, expected_input_slot)
        })
        .collect();

    // Assert
    for (lifted, expected, expected_input_slot) in results {
        assert_eq!(lifted, expected);
        assert_eq!(lifted.disposition(), SignatureDisposition::ValueRefusal);
        assert_eq!(lifted.operation(), SignatureOperationKind::Verify);
        assert_eq!(
            lifted.refusal_detail(),
            Some(&SignatureRefusalDetail::ReceiptFormRefusal {
                expected_slot: expected_input_slot,
            }),
        );
        assert!(lifted.member_source().is_none());
        assert!(!lifted.has_unconsumed_signing_material());
    }
} // receipt_refusal_signature_error_lifts_verify_refusal_for_all_three_slots
