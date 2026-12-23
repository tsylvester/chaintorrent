//! Unit tests for `Secp256k1SignReason`, `Secp256k1VerifyReason`, `Secp256k1ErrorCause`, `Secp256k1Error::new`, metadata projections, and single-use signing-material recovery (`CR-03`, `X33`).

use signature_port::declaration::{
    SignatureByteWidthBoundsConstructorParamsOverrides, SignatureContextPolicy,
    SignatureDeclarationError, SignatureIdentifier, SignatureLayerRole, SignatureOperationKind,
    SigningKeyConstructorParamsOverrides, SigningKeyFormDescriptor,
    build_signature_byte_width_bounds, build_single_use_signing_material,
};
use signature_port::error::{SignatureDisposition, SignaturePreEffectDisposition};

use crate::declaration::SECP256K1_MEMBER_IDENTIFIER;
use crate::error::{
    Secp256k1Error, Secp256k1ErrorCause, Secp256k1ErrorClassification, Secp256k1ErrorOverrides,
    Secp256k1ErrorParams, Secp256k1ErrorParamsOverrides, Secp256k1FamilyErrorParams,
    Secp256k1ReceiptRefusalOperation, Secp256k1ReceiptRefusalParams, Secp256k1SignReason,
    Secp256k1VerifyReason, build_secp256k1_error, build_secp256k1_error_params,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-03, X33, BRANCH-SIGN-REASON-VALUE-REFUSAL
/// Contract: every ValueRefusal Secp256k1SignReason variant classifies disposition as SignaturePreEffectDisposition::ValueRefusal and operation as SignatureOperationKind::Sign.
/// Arrange: all eight ValueRefusal variants of Secp256k1SignReason covering receipt decode, X33 rotation denial, layer/context scoping, bounds, disallowed commitment, signing scalar, and commitment mismatch.
/// Act: evaluate disposition() and operation() across all eight variants.
/// Assert: every variant returns SignaturePreEffectDisposition::ValueRefusal and SignatureOperationKind::Sign, and all owned error types satisfy Send + Sync + 'static.
#[test]
fn sign_reason_value_refusal_variants_classify_operation_and_disposition() {
    // Arrange
    assert_send_sync_static::<Secp256k1SignReason>();
    assert_send_sync_static::<Secp256k1VerifyReason>();
    assert_send_sync_static::<Secp256k1ErrorCause>();
    assert_send_sync_static::<Secp256k1ErrorClassification>();
    assert_send_sync_static::<Secp256k1ErrorParams>();
    assert_send_sync_static::<Secp256k1FamilyErrorParams>();
    assert_send_sync_static::<Secp256k1ReceiptRefusalOperation>();
    assert_send_sync_static::<Secp256k1ReceiptRefusalParams>();
    assert_send_sync_static::<Secp256k1Error>();

    let bounds =
        build_signature_byte_width_bounds(SignatureByteWidthBoundsConstructorParamsOverrides {
            min_bytes: Some(16),
            max_bytes: Some(16),
        });
    let reasons = [
        Secp256k1SignReason::SigningKeyReceipt(SignatureDeclarationError::EmptyProductEncoding),
        Secp256k1SignReason::MessageReceipt(SignatureDeclarationError::NonCanonicalProductEncoding),
        Secp256k1SignReason::PqRotationAndMigrationAuthorityDenied {
            layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
        },
        Secp256k1SignReason::DisallowedLayerOrContextPolicy {
            layer_role: SignatureLayerRole::HandshakeAndContent,
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
        },
        Secp256k1SignReason::DomainContextOutsideDeclaredBounds {
            declared_bounds: bounds,
            actual_bytes: 32,
        },
        Secp256k1SignReason::DisallowedSignerKeyCommitment,
        Secp256k1SignReason::InvalidSigningKeyScalar { actual_bytes: 31 },
        Secp256k1SignReason::SigningKeyCommitmentMismatch,
    ];

    // Act
    let results: Vec<(SignatureOperationKind, SignaturePreEffectDisposition)> = reasons
        .iter()
        .map(|reason| (reason.operation(), reason.disposition()))
        .collect();

    // Assert
    assert_eq!(results.len(), 8);
    for (operation, disposition) in results {
        assert_eq!(operation, SignatureOperationKind::Sign);
        assert_eq!(disposition, SignaturePreEffectDisposition::ValueRefusal);
    }
} // sign_reason_value_refusal_variants_classify_operation_and_disposition

/// Covers: CR-03, BRANCH-SIGN-REASON-PRE-EFFECT-FAILURE
/// Contract: every PreEffectFailure Secp256k1SignReason variant classifies disposition as SignaturePreEffectDisposition::PreEffectFailure and operation as SignatureOperationKind::Sign.
/// Arrange: all three PreEffectFailure variants of Secp256k1SignReason (DeterministicSigningRefused, SingleUseCustody, SignatureProduct).
/// Act: evaluate disposition() and operation() across all three variants.
/// Assert: every variant returns SignaturePreEffectDisposition::PreEffectFailure and SignatureOperationKind::Sign.
#[test]
fn sign_reason_pre_effect_failure_variants_classify_operation_and_disposition() {
    // Arrange
    let reasons = [
        Secp256k1SignReason::DeterministicSigningRefused,
        Secp256k1SignReason::SingleUseCustody(
            SignatureDeclarationError::ProductFrameLengthOverflow,
        ),
        Secp256k1SignReason::SignatureProduct(SignatureDeclarationError::EmptyProductEncoding),
    ];

    // Act
    let results: Vec<(SignatureOperationKind, SignaturePreEffectDisposition)> = reasons
        .iter()
        .map(|reason| (reason.operation(), reason.disposition()))
        .collect();

    // Assert
    assert_eq!(results.len(), 3);
    for (operation, disposition) in results {
        assert_eq!(operation, SignatureOperationKind::Sign);
        assert_eq!(disposition, SignaturePreEffectDisposition::PreEffectFailure);
    }
} // sign_reason_pre_effect_failure_variants_classify_operation_and_disposition

/// Covers: CR-03, X33, BRANCH-VERIFY-REASON-VALUE-REFUSAL
/// Contract: every ValueRefusal Secp256k1VerifyReason variant classifies disposition as SignaturePreEffectDisposition::ValueRefusal and operation as SignatureOperationKind::Verify.
/// Arrange: all fourteen ValueRefusal variants of Secp256k1VerifyReason covering receipts, X33 rotation denial, layer/context scoping, bounds, commitments, key/signature encodings, high-s malleability, and verification rejection.
/// Act: evaluate disposition() and operation() across all fourteen variants.
/// Assert: every variant returns SignaturePreEffectDisposition::ValueRefusal and SignatureOperationKind::Verify.
#[test]
fn verify_reason_value_refusal_variants_classify_operation_and_disposition() {
    // Arrange
    let bounds =
        build_signature_byte_width_bounds(SignatureByteWidthBoundsConstructorParamsOverrides {
            min_bytes: Some(24),
            max_bytes: Some(24),
        });
    let reasons = [
        Secp256k1VerifyReason::VerifyingKeyReceipt(SignatureDeclarationError::EmptyProductEncoding),
        Secp256k1VerifyReason::MessageReceipt(
            SignatureDeclarationError::NonCanonicalProductEncoding,
        ),
        Secp256k1VerifyReason::DigitalSignatureReceipt(
            SignatureDeclarationError::ProductFrameLengthOverflow,
        ),
        Secp256k1VerifyReason::PqRotationAndMigrationAuthorityDenied {
            layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
        },
        Secp256k1VerifyReason::DisallowedLayerOrContextPolicy {
            layer_role: SignatureLayerRole::ChainPqNativeIntent,
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
        },
        Secp256k1VerifyReason::DomainContextOutsideDeclaredBounds {
            declared_bounds: bounds,
            actual_bytes: 40,
        },
        Secp256k1VerifyReason::DisallowedSignerKeyCommitment,
        Secp256k1VerifyReason::SignerKeyCommitmentMismatch,
        Secp256k1VerifyReason::SignatureLayerOrContextMismatch {
            message_layer_role: SignatureLayerRole::BaseChainAccountAndIntent,
            signature_layer_role: SignatureLayerRole::ClaimVoucherAttestation,
            message_context_policy: SignatureContextPolicy::EmptyExternalStandard,
            signature_context_policy: SignatureContextPolicy::RequiredNonEmpty,
        },
        Secp256k1VerifyReason::InvalidVerifyingKeyEncoding { actual_bytes: 32 },
        Secp256k1VerifyReason::VerifyingKeyCommitmentMismatch,
        Secp256k1VerifyReason::InvalidSignatureEncoding { actual_bytes: 63 },
        Secp256k1VerifyReason::NonCanonicalHighSSignature,
        Secp256k1VerifyReason::VerificationRejected,
    ];

    // Act
    let results: Vec<(SignatureOperationKind, SignaturePreEffectDisposition)> = reasons
        .iter()
        .map(|reason| (reason.operation(), reason.disposition()))
        .collect();

    // Assert
    assert_eq!(results.len(), 14);
    for (operation, disposition) in results {
        assert_eq!(operation, SignatureOperationKind::Verify);
        assert_eq!(disposition, SignaturePreEffectDisposition::ValueRefusal);
    }
} // verify_reason_value_refusal_variants_classify_operation_and_disposition

/// Covers: CR-03, BRANCH-VERIFY-REASON-PRE-EFFECT-FAILURE
/// Contract: Secp256k1VerifyReason::VerificationProduct classifies disposition as SignaturePreEffectDisposition::PreEffectFailure and operation as SignatureOperationKind::Verify.
/// Arrange: Secp256k1VerifyReason::VerificationProduct wrapping SignatureDeclarationError::EmptyProductEncoding.
/// Act: evaluate disposition() and operation().
/// Assert: returns SignaturePreEffectDisposition::PreEffectFailure and SignatureOperationKind::Verify.
#[test]
fn verify_reason_pre_effect_failure_variant_classifies_operation_and_disposition() {
    // Arrange
    let reason =
        Secp256k1VerifyReason::VerificationProduct(SignatureDeclarationError::EmptyProductEncoding);

    // Act
    let operation = reason.operation();
    let disposition = reason.disposition();

    // Assert
    assert_eq!(operation, SignatureOperationKind::Verify);
    assert_eq!(disposition, SignaturePreEffectDisposition::PreEffectFailure);
} // verify_reason_pre_effect_failure_variant_classifies_operation_and_disposition

/// Covers: CR-03, X33, BRANCH-CAUSE-PROJECTIONS
/// Contract: Secp256k1ErrorCause delegates operation() and disposition() exhaustively to its inner Secp256k1SignReason or Secp256k1VerifyReason.
/// Arrange: two Sign causes (ValueRefusal and PreEffectFailure) and two Verify causes (ValueRefusal and PreEffectFailure).
/// Act: evaluate operation() and disposition() on each Secp256k1ErrorCause.
/// Assert: each cause returns its inner reason's exact SignatureOperationKind and SignaturePreEffectDisposition.
#[test]
fn error_cause_delegates_operation_and_disposition_to_inner_reason() {
    // Arrange
    let sign_refusal =
        Secp256k1ErrorCause::Sign(Secp256k1SignReason::InvalidSigningKeyScalar { actual_bytes: 0 });
    let sign_pre_effect =
        Secp256k1ErrorCause::Sign(Secp256k1SignReason::DeterministicSigningRefused);
    let verify_refusal =
        Secp256k1ErrorCause::Verify(Secp256k1VerifyReason::NonCanonicalHighSSignature);
    let verify_pre_effect = Secp256k1ErrorCause::Verify(
        Secp256k1VerifyReason::VerificationProduct(SignatureDeclarationError::EmptyProductEncoding),
    );

    // Act
    let outcomes = [
        (sign_refusal.operation(), sign_refusal.disposition()),
        (sign_pre_effect.operation(), sign_pre_effect.disposition()),
        (verify_refusal.operation(), verify_refusal.disposition()),
        (
            verify_pre_effect.operation(),
            verify_pre_effect.disposition(),
        ),
    ];

    // Assert
    assert_eq!(
        outcomes,
        [
            (
                SignatureOperationKind::Sign,
                SignaturePreEffectDisposition::ValueRefusal,
            ),
            (
                SignatureOperationKind::Sign,
                SignaturePreEffectDisposition::PreEffectFailure,
            ),
            (
                SignatureOperationKind::Verify,
                SignaturePreEffectDisposition::ValueRefusal,
            ),
            (
                SignatureOperationKind::Verify,
                SignaturePreEffectDisposition::PreEffectFailure,
            ),
        ],
    );
} // error_cause_delegates_operation_and_disposition_to_inner_reason

/// Covers: CR-03, X33, BRANCH-NEW-SIGN-ERROR, BRANCH-ERROR-METADATA-AND-REASON-PROJECTIONS
/// Contract: Secp256k1Error::new seals a Sign classification infallibly with SignatureIdentifier::Secp256k1, SignatureOperationKind::Sign, widened SignatureDisposition, Some(sign_reason), None verify_reason, and moved unconsumed signing material.
/// Arrange: Secp256k1ErrorParams constructed with Secp256k1SignReason::DeterministicSigningRefused and Some(SingleUseSigningMaterial) plus default builder baseline.
/// Act: construct Secp256k1Error::new and inspect all metadata and cause accessors.
/// Assert: member_identifier, operation, pre_effect_disposition, disposition, cause, sign_reason, verify_reason, and has_unconsumed_signing_material all match exact Sign invariants.
#[test]
fn new_sign_error_projects_metadata_and_reason_infallibly() {
    // Arrange
    let material = build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
        form_descriptor: Some(SigningKeyFormDescriptor::Secp256k1IdentityScalar),
        ..SigningKeyConstructorParamsOverrides::default()
    });
    let default_params = build_secp256k1_error_params(Secp256k1ErrorParamsOverrides::default());
    let default_error = build_secp256k1_error(Secp256k1ErrorOverrides::default());
    let params = build_secp256k1_error_params(Secp256k1ErrorParamsOverrides {
        classification: Some(Secp256k1ErrorClassification::Sign {
            reason: Secp256k1SignReason::DeterministicSigningRefused,
            unconsumed_signing_material: Some(material),
        }),
    });

    // Act
    let error = Secp256k1Error::new(params);
    let from_default_params = Secp256k1Error::new(default_params);

    // Assert
    assert_eq!(from_default_params, default_error);
    assert_eq!(error.member_identifier(), SECP256K1_MEMBER_IDENTIFIER);
    assert_eq!(error.member_identifier(), SignatureIdentifier::Secp256k1);
    assert_eq!(error.operation(), SignatureOperationKind::Sign);
    assert_eq!(
        error.pre_effect_disposition(),
        SignaturePreEffectDisposition::PreEffectFailure,
    );
    assert_eq!(error.disposition(), SignatureDisposition::PreEffectFailure);
    assert_eq!(
        error.cause(),
        &Secp256k1ErrorCause::Sign(Secp256k1SignReason::DeterministicSigningRefused),
    );
    assert_eq!(
        error.sign_reason(),
        Some(&Secp256k1SignReason::DeterministicSigningRefused),
    );
    assert_eq!(error.verify_reason(), None);
    assert!(error.has_unconsumed_signing_material());
} // new_sign_error_projects_metadata_and_reason_infallibly

/// Covers: CR-03, X33, BRANCH-NEW-VERIFY-ERROR, BRANCH-ERROR-METADATA-AND-REASON-PROJECTIONS
/// Contract: Secp256k1Error::new seals a Verify classification infallibly with SignatureIdentifier::Secp256k1, SignatureOperationKind::Verify, exact disposition, None sign_reason, Some(verify_reason), and zero unconsumed signing material.
/// Arrange: Secp256k1ErrorOverrides overridden with Secp256k1ErrorClassification::Verify carrying Secp256k1VerifyReason::VerificationRejected.
/// Act: construct Secp256k1Error via build_secp256k1_error and inspect all metadata and cause accessors.
/// Assert: member_identifier, operation, pre_effect_disposition, disposition, cause, sign_reason, verify_reason, and has_unconsumed_signing_material == false all match.
#[test]
fn new_verify_error_projects_metadata_and_forbids_single_use_material() {
    // Arrange
    let overrides = Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Verify {
            reason: Secp256k1VerifyReason::VerificationRejected,
        }),
    };

    // Act
    let error = build_secp256k1_error(overrides);

    // Assert
    assert_eq!(error.member_identifier(), SignatureIdentifier::Secp256k1);
    assert_eq!(error.operation(), SignatureOperationKind::Verify);
    assert_eq!(
        error.pre_effect_disposition(),
        SignaturePreEffectDisposition::ValueRefusal,
    );
    assert_eq!(error.disposition(), SignatureDisposition::ValueRefusal);
    assert_eq!(
        error.cause(),
        &Secp256k1ErrorCause::Verify(Secp256k1VerifyReason::VerificationRejected),
    );
    assert_eq!(error.sign_reason(), None);
    assert_eq!(
        error.verify_reason(),
        Some(&Secp256k1VerifyReason::VerificationRejected),
    );
    assert!(!error.has_unconsumed_signing_material());
} // new_verify_error_projects_metadata_and_forbids_single_use_material

/// Covers: CR-03, BRANCH-SINGLE-USE-RECOVERY-PRESENT, BRANCH-SINGLE-USE-RECOVERY-ABSENT
/// Contract: when unconsumed SingleUseSigningMaterial is present on Sign, form inspectors report its closed descriptors without consuming self, take_unconsumed_signing_material extracts it once leaving self intact and absent, and into_unconsumed_signing_material moves it out by value; when absent (persistent Sign, Verify, or after take), inspectors and extractors return false/None.
/// Arrange: two identical Sign errors holding SingleUseSigningMaterial built via build_single_use_signing_material, one persistent Sign error without material, and one Verify error.
/// Act: query form descriptors, extract once via take_unconsumed_signing_material and retry, extract by value via into_unconsumed_signing_material on the second Sign error, and inspect absent errors.
/// Assert: present inspectors return Secp256k1IdentityScalar and its SingleUseFormDescriptor, extracted materials equal the expected SingleUseSigningMaterial, second take returns None while cause stays intact, and absent errors return false/None.
#[test]
fn single_use_recovery_inspects_and_moves_material_present_and_absent() {
    // Arrange
    let expected_material =
        build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
            form_descriptor: Some(SigningKeyFormDescriptor::Secp256k1IdentityScalar),
            ..SigningKeyConstructorParamsOverrides::default()
        });
    let expected_key_form = SigningKeyFormDescriptor::Secp256k1IdentityScalar;
    let expected_single_use_form = expected_key_form.single_use_form_descriptor();

    let mut sign_for_take = build_secp256k1_error(Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Sign {
            reason: Secp256k1SignReason::SigningKeyCommitmentMismatch,
            unconsumed_signing_material: Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(SigningKeyFormDescriptor::Secp256k1IdentityScalar),
                    ..SigningKeyConstructorParamsOverrides::default()
                },
            )),
        }),
    });
    let sign_for_into = build_secp256k1_error(Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Sign {
            reason: Secp256k1SignReason::SigningKeyCommitmentMismatch,
            unconsumed_signing_material: Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(SigningKeyFormDescriptor::Secp256k1IdentityScalar),
                    ..SigningKeyConstructorParamsOverrides::default()
                },
            )),
        }),
    });
    let persistent_sign = build_secp256k1_error(Secp256k1ErrorOverrides::default());
    let mut verify_err = build_secp256k1_error(Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Verify {
            reason: Secp256k1VerifyReason::NonCanonicalHighSSignature,
        }),
    });

    // Act
    let present_before_take = sign_for_take.has_unconsumed_signing_material();
    let key_form_before_take = sign_for_take.unconsumed_signing_key_form();
    let single_use_form_before_take = sign_for_take.unconsumed_single_use_form();
    let taken_first = sign_for_take.take_unconsumed_signing_material();
    let taken_second = sign_for_take.take_unconsumed_signing_material();
    let moved_by_into = sign_for_into.into_unconsumed_signing_material();
    let verify_take = verify_err.take_unconsumed_signing_material();

    // Assert
    assert!(present_before_take);
    assert_eq!(key_form_before_take, Some(expected_key_form));
    assert_eq!(single_use_form_before_take, Some(expected_single_use_form));
    assert_eq!(taken_first.as_ref(), Some(&expected_material));
    assert!(taken_second.is_none());
    assert!(!sign_for_take.has_unconsumed_signing_material());
    assert_eq!(sign_for_take.unconsumed_signing_key_form(), None);
    assert_eq!(sign_for_take.unconsumed_single_use_form(), None);
    assert_eq!(
        sign_for_take.sign_reason(),
        Some(&Secp256k1SignReason::SigningKeyCommitmentMismatch),
    );
    assert!(sign_for_take.into_unconsumed_signing_material().is_none());

    assert_eq!(moved_by_into.as_ref(), Some(&expected_material));

    assert!(!persistent_sign.has_unconsumed_signing_material());
    assert_eq!(persistent_sign.unconsumed_signing_key_form(), None);
    assert_eq!(persistent_sign.unconsumed_single_use_form(), None);
    assert!(persistent_sign.into_unconsumed_signing_material().is_none());

    assert!(!verify_err.has_unconsumed_signing_material());
    assert_eq!(verify_err.unconsumed_signing_key_form(), None);
    assert_eq!(verify_err.unconsumed_single_use_form(), None);
    assert!(verify_take.is_none());
    assert!(verify_err.into_unconsumed_signing_material().is_none());
} // single_use_recovery_inspects_and_moves_material_present_and_absent
