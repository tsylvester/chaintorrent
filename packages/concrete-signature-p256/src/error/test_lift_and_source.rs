//! Unit tests covering `P256Error::into_signature_error` family-error lifting (acceptance
//! refusal lifting, opaque-source boxing, and single-use material hoisting) and
//! `std::error::Error::source` chaining (`CR-03`, `LC08`).

use std::error::Error;

use protocol_products::key_commitment::SignatureSchemeId;
use signature_port::acceptance::SignatureCompositionRefusal;
use signature_port::declaration::{
    DigitalSignatureFormDescriptor, ECDSA_P256_SIGNING_KEY_BYTES, SignatureContextPolicy,
    SignatureDeclarationError, SignatureIdentifier, SignatureInputSlot, SignatureKeyUsageIsolation,
    SignatureLayerRole, SignatureOperationKind, SignatureSignInputSlot, SignatureVerifyInputSlot,
};
use signature_port::error::{
    SignatureDisposition, SignatureError, SignatureErrorClassification, SignatureErrorParams,
    SignaturePreEffectDisposition, SignatureRecoverableSignCause, SignatureRefusalDetail,
    SignatureSafeRecoveryAction, SignatureVerifyCause,
};

use crate::declaration::P256_MEMBER_IDENTIFIER;
use crate::error::{
    P256Error, P256ErrorClassification, P256ErrorParamsOverrides, P256ErrorReason,
    P256IntoSignatureErrorParamsOverrides, P256SignDeclarationStage, P256SignErrorReason,
    P256VerifyDeclarationStage, P256VerifyErrorReason, build_p256_error,
    build_p256_into_signature_error_params,
};

use super::test::build_p256_single_use_material;

/// Covers: CR-03, LC08, BRANCH-LIFT-SIGN-ACCEPTANCE-REFUSAL-TO-SIGNATURE-ERROR
/// Contract: into_signature_error lifts Sign SignatureAcceptance reasons into SignatureError::new with ValueRefusal, ReceiptFormRefusal { expected_slot }, member_source() == None, propagated stage_idempotency_key, and unconsumed SingleUseSigningMaterial preserved by move.
/// Arrange: two Sign SignatureAcceptance P256Error values (SigningKey slot with SingleUseSigningMaterial and Some stage_idempotency_key; MessageTranscript slot without material and None stage_idempotency_key).
/// Act: invoke into_signature_error on each P256Error and extract unconsumed_signing_material from the first SignatureError.
/// Assert: lifted SignatureError equals expected SignatureError::new whole-error values, member_source() is None, recovery action is RejectInputAndInspectCause, stage_idempotency_key propagates unchanged, and SingleUseSigningMaterial is recovered intact by move.
#[test]
fn into_signature_error_lifts_sign_acceptance_refusal_with_slot_and_single_use_material() {
    // Arrange
    let lift_params =
        build_p256_into_signature_error_params(P256IntoSignatureErrorParamsOverrides::default());
    let none_params =
        build_p256_into_signature_error_params(P256IntoSignatureErrorParamsOverrides {
            stage_idempotency_key: Some(None),
        });
    let key_err = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Sign {
            reason: P256SignErrorReason::SignatureAcceptance(
                SignatureCompositionRefusal::ZeroProvenanceCommitment,
            ),
            unconsumed_signing_material: Some(build_p256_single_use_material(
                [0x51_u8; ECDSA_P256_SIGNING_KEY_BYTES],
                0x62,
            )),
        }),
    });
    let msg_err = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Sign {
            reason: P256SignErrorReason::SignatureAcceptance(
                SignatureCompositionRefusal::SchemeDisallowedForLayer {
                    member_identifier: SignatureIdentifier::P256,
                    scheme_id: SignatureSchemeId::EcdsaP256,
                    layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
                },
            ),
            unconsumed_signing_material: None,
        }),
    });
    let expected_key_sig_err = SignatureError::new(SignatureErrorParams {
        member_identifier: P256_MEMBER_IDENTIFIER,
        stage_idempotency_key: lift_params.stage_idempotency_key,
        classification: SignatureErrorClassification::SignPreEffect {
            disposition: SignaturePreEffectDisposition::ValueRefusal,
            cause: SignatureRecoverableSignCause::ReceiptFormRefusal {
                expected_slot: SignatureSignInputSlot::SigningKey,
            },
            unconsumed_signing_material: Some(build_p256_single_use_material(
                [0x51_u8; ECDSA_P256_SIGNING_KEY_BYTES],
                0x62,
            )),
        },
    });
    let expected_msg_sig_err = SignatureError::new(SignatureErrorParams {
        member_identifier: P256_MEMBER_IDENTIFIER,
        stage_idempotency_key: None,
        classification: SignatureErrorClassification::SignPreEffect {
            disposition: SignaturePreEffectDisposition::ValueRefusal,
            cause: SignatureRecoverableSignCause::ReceiptFormRefusal {
                expected_slot: SignatureSignInputSlot::MessageTranscript,
            },
            unconsumed_signing_material: None,
        },
    });

    // Act
    let mut lifted_key = key_err.into_signature_error(lift_params);
    let lifted_msg = msg_err.into_signature_error(none_params);

    // Assert
    assert_eq!(lifted_key, expected_key_sig_err);
    assert_eq!(lifted_msg, expected_msg_sig_err);
    assert_eq!(lifted_key.disposition(), SignatureDisposition::ValueRefusal);
    assert_eq!(lifted_key.member_identifier(), SignatureIdentifier::P256);
    assert_eq!(lifted_key.operation(), SignatureOperationKind::Sign);
    assert_eq!(
        lifted_key.refusal_detail(),
        Some(&SignatureRefusalDetail::ReceiptFormRefusal {
            expected_slot: SignatureInputSlot::SigningKey,
        }),
    );
    assert!(lifted_key.member_source().is_none());
    assert_eq!(
        lifted_key.safe_recovery_action(),
        SignatureSafeRecoveryAction::RejectInputAndInspectCause,
    );
    assert_eq!(
        lifted_key.take_unconsumed_signing_material(),
        Some(build_p256_single_use_material(
            [0x51_u8; ECDSA_P256_SIGNING_KEY_BYTES],
            0x62,
        )),
    );
    assert!(!lifted_key.has_unconsumed_signing_material());
    assert!(lifted_msg.member_source().is_none());
    assert_eq!(lifted_msg.stage_idempotency_key(), None);
} // into_signature_error_lifts_sign_acceptance_refusal_with_slot_and_single_use_material

/// Covers: CR-03, LC08, BRANCH-LIFT-SIGN-MEMBER-SOURCE-TO-SIGNATURE-ERROR
/// Contract: into_signature_error lifts every non-acceptance Sign reason by hoisting unconsumed SingleUseSigningMaterial out of P256Error ahead of boxing into MemberSource so callers recover both &P256Error via downcast_member_source and SingleUseSigningMaterial on SignatureError.
/// Arrange: Sign P256Error carrying SigningKeyCommitmentMismatch and SingleUseSigningMaterial alongside stage_idempotency_key.
/// Act: lift via into_signature_error, downcast_member_source::<P256Error>(), and extract SingleUseSigningMaterial via into_unconsumed_signing_material().
/// Assert: lifted SignatureError equals expected MemberSource SignatureError, downcast recovers Some(&P256Error) with exact reason and has_unconsumed_signing_material() == false, and into_unconsumed_signing_material() returns the exact hoisted SingleUseSigningMaterial.
#[test]
fn into_signature_error_hoists_single_use_material_and_boxes_sign_member_source() {
    // Arrange
    let lift_params =
        build_p256_into_signature_error_params(P256IntoSignatureErrorParamsOverrides::default());
    let sign_err = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Sign {
            reason: P256SignErrorReason::SigningKeyCommitmentMismatch,
            unconsumed_signing_material: Some(build_p256_single_use_material(
                [0x73_u8; ECDSA_P256_SIGNING_KEY_BYTES],
                0x84,
            )),
        }),
    });
    let expected_boxed_inner = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Sign {
            reason: P256SignErrorReason::SigningKeyCommitmentMismatch,
            unconsumed_signing_material: None,
        }),
    });
    let expected_outer = SignatureError::new(SignatureErrorParams {
        member_identifier: P256_MEMBER_IDENTIFIER,
        stage_idempotency_key: lift_params.stage_idempotency_key,
        classification: SignatureErrorClassification::SignPreEffect {
            disposition: SignaturePreEffectDisposition::ValueRefusal,
            cause: SignatureRecoverableSignCause::MemberSource(Box::new(build_p256_error(
                P256ErrorParamsOverrides {
                    classification: Some(P256ErrorClassification::Sign {
                        reason: P256SignErrorReason::SigningKeyCommitmentMismatch,
                        unconsumed_signing_material: None,
                    }),
                },
            ))),
            unconsumed_signing_material: Some(build_p256_single_use_material(
                [0x73_u8; ECDSA_P256_SIGNING_KEY_BYTES],
                0x84,
            )),
        },
    });

    // Act
    let lifted = sign_err.into_signature_error(lift_params);
    let downcast = lifted.downcast_member_source::<P256Error>();

    // Assert
    assert_eq!(lifted, expected_outer);
    assert_eq!(downcast, Some(&expected_boxed_inner));
    assert!(
        downcast.is_some_and(|inner| !inner.has_unconsumed_signing_material()
            && inner.reason()
                == &P256ErrorReason::Sign(P256SignErrorReason::SigningKeyCommitmentMismatch))
    );
    assert_eq!(
        lifted.safe_recovery_action(),
        SignatureSafeRecoveryAction::RejectInputAndInspectCause,
    );
    assert_eq!(
        lifted.into_unconsumed_signing_material(),
        Some(build_p256_single_use_material(
            [0x73_u8; ECDSA_P256_SIGNING_KEY_BYTES],
            0x84,
        )),
    );
} // into_signature_error_hoists_single_use_material_and_boxes_sign_member_source

/// Covers: CR-03, LC08, BRANCH-LIFT-VERIFY-ACCEPTANCE-REFUSAL-TO-SIGNATURE-ERROR
/// Contract: into_signature_error lifts Verify SignatureAcceptance reasons into SignatureError::new with Verify ValueRefusal, ReceiptFormRefusal { expected_slot }, member_source() == None, and has_unconsumed_signing_material() == false.
/// Arrange: three Verify SignatureAcceptance P256Error values covering VerifyingKey, DigitalSignature, and MessageTranscript slots.
/// Act: lift each via into_signature_error with built P256IntoSignatureErrorParams.
/// Assert: each lifted SignatureError matches expected Verify SignatureError::new whole-error equality, member_source() is None, and has_unconsumed_signing_material() is false.
#[test]
fn into_signature_error_lifts_verify_acceptance_refusals_across_all_verify_slots() {
    // Arrange
    let lift_params =
        build_p256_into_signature_error_params(P256IntoSignatureErrorParamsOverrides::default());
    let cases = [
        (
            SignatureCompositionRefusal::ZeroProvenanceCommitment,
            SignatureVerifyInputSlot::VerifyingKey,
        ),
        (
            SignatureCompositionRefusal::UnacceptedDigitalSignatureForm {
                member_identifier: SignatureIdentifier::P256,
                expected_scheme: SignatureSchemeId::EcdsaP256,
                expected_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
                form_descriptor: DigitalSignatureFormDescriptor::Ed25519,
            },
            SignatureVerifyInputSlot::DigitalSignature,
        ),
        (
            SignatureCompositionRefusal::PqRotationAndMigrationAuthorityDenied {
                member_identifier: SignatureIdentifier::P256,
                scheme_id: SignatureSchemeId::EcdsaP256,
                layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
            },
            SignatureVerifyInputSlot::MessageTranscript,
        ),
    ];

    for (refusal, expected_slot) in cases {
        let verify_err = build_p256_error(P256ErrorParamsOverrides {
            classification: Some(P256ErrorClassification::Verify {
                reason: P256VerifyErrorReason::SignatureAcceptance(refusal),
            }),
        });
        let expected_sig_err = SignatureError::new(SignatureErrorParams {
            member_identifier: P256_MEMBER_IDENTIFIER,
            stage_idempotency_key: lift_params.stage_idempotency_key,
            classification: SignatureErrorClassification::Verify {
                disposition: SignatureDisposition::ValueRefusal,
                cause: SignatureVerifyCause::ReceiptFormRefusal { expected_slot },
            },
        });

        // Act
        let lifted = verify_err.into_signature_error(lift_params);

        // Assert
        assert_eq!(lifted, expected_sig_err);
        assert!(lifted.member_source().is_none());
        assert!(!lifted.has_unconsumed_signing_material());
        assert_eq!(lifted.operation(), SignatureOperationKind::Verify);
    }
} // into_signature_error_lifts_verify_acceptance_refusals_across_all_verify_slots

/// Covers: CR-03, LC08, BRANCH-LIFT-VERIFY-MEMBER-SOURCE-TO-SIGNATURE-ERROR
/// Contract: into_signature_error lifts every non-acceptance Verify reason by boxing P256Error into MemberSource with ValueRefusal and zero single-use signing material.
/// Arrange: Verify P256Error carrying VerifyingKeyCommitmentMismatch and built P256IntoSignatureErrorParams.
/// Act: lift via into_signature_error and downcast_member_source::<P256Error>().
/// Assert: lifted SignatureError equals expected Verify MemberSource SignatureError, downcast recovers Some(&P256Error) with exact reason, and has_unconsumed_signing_material() is false.
#[test]
fn into_signature_error_boxes_verify_member_source_without_single_use_material() {
    // Arrange
    let lift_params =
        build_p256_into_signature_error_params(P256IntoSignatureErrorParamsOverrides::default());
    let verify_err = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Verify {
            reason: P256VerifyErrorReason::VerifyingKeyCommitmentMismatch,
        }),
    });
    let expected_inner = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Verify {
            reason: P256VerifyErrorReason::VerifyingKeyCommitmentMismatch,
        }),
    });
    let expected_outer = SignatureError::new(SignatureErrorParams {
        member_identifier: P256_MEMBER_IDENTIFIER,
        stage_idempotency_key: lift_params.stage_idempotency_key,
        classification: SignatureErrorClassification::Verify {
            disposition: SignatureDisposition::ValueRefusal,
            cause: SignatureVerifyCause::MemberSource(Box::new(build_p256_error(
                P256ErrorParamsOverrides {
                    classification: Some(P256ErrorClassification::Verify {
                        reason: P256VerifyErrorReason::VerifyingKeyCommitmentMismatch,
                    }),
                },
            ))),
        },
    });

    // Act
    let lifted = verify_err.into_signature_error(lift_params);
    let downcast = lifted.downcast_member_source::<P256Error>();

    // Assert
    assert_eq!(lifted, expected_outer);
    assert_eq!(downcast, Some(&expected_inner));
    assert!(!lifted.has_unconsumed_signing_material());
    assert_eq!(lifted.operation(), SignatureOperationKind::Verify);
} // into_signature_error_boxes_verify_member_source_without_single_use_material

/// Covers: CR-03, LC08, BRANCH-ERROR-SOURCE-DECLARATION, BRANCH-ERROR-SOURCE-ACCEPTANCE, BRANCH-ERROR-SOURCE-CONFINED-LEAF
/// Contract: Error::source returns Some(&SignatureDeclarationError) on Sign and Verify SignatureDeclaration reasons, Some(&SignatureCompositionRefusal) on Sign and Verify SignatureAcceptance reasons, and None on all confined p256 and cross-slot leaf reasons.
/// Arrange: Sign and Verify SignatureDeclaration errors, Sign and Verify SignatureAcceptance errors, and all 11 confined leaf errors across Sign and Verify.
/// Act: inspect Error::source() and downcast to the expected upstream error type where Some.
/// Assert: declaration sources downcast to exact SignatureDeclarationError, acceptance sources downcast to exact SignatureCompositionRefusal, and every confined leaf returns None.
#[test]
fn error_source_chains_declaration_and_acceptance_and_confines_all_leaf_reasons() {
    // Arrange
    let sign_decl_source = SignatureDeclarationError::EmptyProductEncoding;
    let verify_decl_source = SignatureDeclarationError::NonCanonicalProductEncoding;
    let sign_acc_source = SignatureCompositionRefusal::ZeroProvenanceCommitment;
    let verify_acc_source = SignatureCompositionRefusal::TooManyProvenanceCommitments {
        actual_count: 65,
        max_count: 64,
    };
    let sign_decl_err = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Sign {
            reason: P256SignErrorReason::SignatureDeclaration {
                stage: P256SignDeclarationStage::MessageReceiptDecode,
                source: sign_decl_source.clone(),
            },
            unconsumed_signing_material: None,
        }),
    });
    let verify_decl_err = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Verify {
            reason: P256VerifyErrorReason::SignatureDeclaration {
                stage: P256VerifyDeclarationStage::DigitalSignatureReceiptDecode,
                source: verify_decl_source.clone(),
            },
        }),
    });
    let sign_acc_err = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Sign {
            reason: P256SignErrorReason::SignatureAcceptance(sign_acc_source),
            unconsumed_signing_material: None,
        }),
    });
    let verify_acc_err = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Verify {
            reason: P256VerifyErrorReason::SignatureAcceptance(verify_acc_source),
        }),
    });
    let confined_leaves = [
        build_p256_error(P256ErrorParamsOverrides {
            classification: Some(P256ErrorClassification::Sign {
                reason: P256SignErrorReason::DomainContextOutsideStageBounds {
                    min_bytes: 1,
                    max_bytes: 255,
                    actual_bytes: 0,
                },
                unconsumed_signing_material: None,
            }),
        }),
        build_p256_error(P256ErrorParamsOverrides {
            classification: Some(P256ErrorClassification::Sign {
                reason: P256SignErrorReason::ExcludedKeyCommitment,
                unconsumed_signing_material: None,
            }),
        }),
        build_p256_error(P256ErrorParamsOverrides {
            classification: Some(P256ErrorClassification::Sign {
                reason: P256SignErrorReason::InvalidSigningKeyScalar,
                unconsumed_signing_material: None,
            }),
        }),
        build_p256_error(P256ErrorParamsOverrides {
            classification: Some(P256ErrorClassification::Sign {
                reason: P256SignErrorReason::SigningKeyCommitmentMismatch,
                unconsumed_signing_material: None,
            }),
        }),
        build_p256_error(P256ErrorParamsOverrides {
            classification: Some(P256ErrorClassification::Sign {
                reason: P256SignErrorReason::SigningFailed,
                unconsumed_signing_material: None,
            }),
        }),
        build_p256_error(P256ErrorParamsOverrides {
            classification: Some(P256ErrorClassification::Verify {
                reason: P256VerifyErrorReason::DomainContextOutsideStageBounds {
                    min_bytes: 0,
                    max_bytes: 0,
                    actual_bytes: 1,
                },
            }),
        }),
        build_p256_error(P256ErrorParamsOverrides {
            classification: Some(P256ErrorClassification::Verify {
                reason: P256VerifyErrorReason::ExcludedKeyCommitment,
            }),
        }),
        build_p256_error(P256ErrorParamsOverrides {
            classification: Some(P256ErrorClassification::Verify {
                reason: P256VerifyErrorReason::InvalidVerifyingKeyEncoding,
            }),
        }),
        build_p256_error(P256ErrorParamsOverrides {
            classification: Some(P256ErrorClassification::Verify {
                reason: P256VerifyErrorReason::VerifyingKeyCommitmentMismatch,
            }),
        }),
        build_p256_error(P256ErrorParamsOverrides {
            classification: Some(P256ErrorClassification::Verify {
                reason: P256VerifyErrorReason::SignerKeyCommitmentMismatch,
            }),
        }),
        build_p256_error(P256ErrorParamsOverrides {
            classification: Some(P256ErrorClassification::Verify {
                reason: P256VerifyErrorReason::SignatureLayerOrContextMismatch {
                    expected_layer_role: SignatureLayerRole::BaseChainAccountAndIntent,
                    actual_layer_role: SignatureLayerRole::ClaimVoucherAttestation,
                    expected_context_policy: SignatureContextPolicy::RequiredNonEmpty,
                    actual_context_policy: SignatureContextPolicy::EmptyExternalStandard,
                },
            }),
        }),
        build_p256_error(P256ErrorParamsOverrides {
            classification: Some(P256ErrorClassification::Verify {
                reason: P256VerifyErrorReason::InvalidSignatureEncoding,
            }),
        }),
        build_p256_error(P256ErrorParamsOverrides {
            classification: Some(P256ErrorClassification::Verify {
                reason: P256VerifyErrorReason::VerificationFailed,
            }),
        }),
    ];

    // Act
    let sign_decl_downcast = sign_decl_err
        .source()
        .and_then(|err| err.downcast_ref::<SignatureDeclarationError>());
    let verify_decl_downcast = verify_decl_err
        .source()
        .and_then(|err| err.downcast_ref::<SignatureDeclarationError>());
    let sign_acc_downcast = sign_acc_err
        .source()
        .and_then(|err| err.downcast_ref::<SignatureCompositionRefusal>());
    let verify_acc_downcast = verify_acc_err
        .source()
        .and_then(|err| err.downcast_ref::<SignatureCompositionRefusal>());

    // Assert
    assert_eq!(sign_decl_downcast, Some(&sign_decl_source));
    assert_eq!(verify_decl_downcast, Some(&verify_decl_source));
    assert_eq!(sign_acc_downcast, Some(&sign_acc_source));
    assert_eq!(verify_acc_downcast, Some(&verify_acc_source));
    for leaf in confined_leaves {
        assert!(
            leaf.source().is_none(),
            "confined leaf must expose zero Error::source: {leaf}",
        );
    }
} // error_source_chains_declaration_and_acceptance_and_confines_all_leaf_reasons
